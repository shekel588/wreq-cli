use std::{
    future::Future,
    ops::ControlFlow,
    pin::Pin,
    str,
    task::{Context, Poll, ready},
};

use futures_util::future::Either;
use http::{
    HeaderMap, Method, Request, Response, StatusCode, Uri,
    header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, LOCATION, TRANSFER_ENCODING},
};
use http_body::Body as HttpBody;
use pin_project_lite::pin_project;
use tower::{BoxError, Service, util::Oneshot};
use url::Url;

use super::{
    BodyRepr,
    policy::{Action, Attempt},
};
use crate::{Body, ext::RequestUri, into_uri::IntoUriSealed, redirect::FollowRedirectPolicy};

/// Maximum response body size (in bytes) to drain before following a redirect.
///
/// Matches Chromium's `kMaxBytesToDrain` (256 KiB):
/// <https://source.chromium.org/chromium/chromium/src/+/main:net/http/http_Stream_factory_job.cc>
///
/// Typical HTML redirect stubs ("301 Moved Permanently") are a few hundred bytes
/// and drain in a single `poll_frame` call with zero extra round-trips, allowing
/// hyper's HTTP/1.1 connection pool to return the socket to the idle pool instead
/// of tearing down the TCP + TLS session. Responses with bodies larger than this
/// threshold (or unknown streaming size that exceeds it) are abandoned so that a
/// redirect cannot stall behind a large download.
const MAX_REDIRECT_DRAIN_BYTES: usize = 256 * 1024;

/// State held while draining a bounded redirect response body before issuing
/// the follow-up request.
struct Draining<B> {
    body: B,
    remaining: usize,
    next: Request<Body>,
}

/// Pending future state for handling redirects.
pub struct Pending<Response> {
    future: Pin<Box<dyn Future<Output = Action> + Send>>,
    location: Uri,
    body: Body,
    res: Response,
}

pin_project! {
    /// Response future for [`FollowRedirect`].
    #[project = ResponseFutureProj]
    pub enum ResponseFuture<S>
    where
        S: Service<Request<Body>>,
    {
        Redirect {
            #[pin]
            future: Either<S::Future, Oneshot<S, Request<Body>>>,
            pending_future: Option<Pending<S::Response>>,
            draining: Option<Draining<<S::Response as IntoParts>::Body>>,
            service: S,
            policy: FollowRedirectPolicy,
            request: Request<()>,
            body_repr: BodyRepr<Body>,
        },

        Direct {
            #[pin]
            future: S::Future,
        },
    }
}

pub trait IntoParts {
    type Body;
}

impl<B> IntoParts for Response<B> {
    type Body = B;
}

impl<S, B> Future for ResponseFuture<S>
where
    S: Service<Request<Body>, Response = Response<B>> + Clone,
    S::Error: From<BoxError>,
    B: HttpBody + Unpin,
{
    type Output = Result<Response<B>, S::Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.project() {
            ResponseFutureProj::Direct { mut future } => future.as_mut().poll(cx),
            ResponseFutureProj::Redirect {
                mut future,
                pending_future,
                draining,
                service,
                policy,
                request,
                body_repr,
            } => {
                // If we are draining the previous 3xx response body to preserve
                // HTTP/1.1 keep-alive connection reuse, finish or abandon that first.
                if let Some(mut state) = draining.take() {
                    if poll_drain_body(&mut state.body, &mut state.remaining, cx).is_pending() {
                        *draining = Some(state);
                        return Poll::Pending;
                    }
                    drop(state.body);
                    future.set(Either::Right(Oneshot::new(service.clone(), state.next)));
                }

                // Check if we have a pending action to resolve
                if let Some(mut state) = pending_future.take() {
                    let action = match state.future.as_mut().poll(cx) {
                        Poll::Ready(action) => action,
                        Poll::Pending => {
                            *pending_future = Some(state);
                            return Poll::Pending;
                        }
                    };

                    return handle_action(
                        cx,
                        RedirectAction {
                            action,
                            future: &mut future,
                            draining,
                            service,
                            policy,
                            request,
                            body: state.body,
                            body_repr,
                            res: state.res,
                            location: state.location,
                        },
                    );
                }

                // Poll the current future to get the response
                let res = {
                    let mut res = ready!(future.as_mut().poll(cx)?);
                    res.extensions_mut()
                        .insert(RequestUri(request.uri().clone()));
                    res
                };

                // Observe the completed hop before rewriting its method or headers for a redirect.
                // https://www.rfc-editor.org/rfc/rfc9110.html#section-15.4
                let res = match policy.on_response(request, res) {
                    ControlFlow::Continue(res) => res,
                    ControlFlow::Break(res) => return Poll::Ready(Ok(policy.finish(res))),
                };

                // Determine if the response is a redirect
                match res.status() {
                    StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND => {
                        // User agents MAY change the request method from POST to GET
                        // (RFC 7231 section 6.4.2. and 6.4.3.).
                        if request.method() == Method::POST {
                            *request.method_mut() = Method::GET;
                            *body_repr = BodyRepr::Empty;
                            drop_payload_headers(request.headers_mut());
                        }
                    }
                    StatusCode::SEE_OTHER => {
                        // A user agent can perform a GET or HEAD request (RFC 7231 section 6.4.4.).
                        if request.method() != Method::HEAD {
                            *request.method_mut() = Method::GET;
                        }
                        *body_repr = BodyRepr::Empty;
                        drop_payload_headers(request.headers_mut());
                    }
                    StatusCode::TEMPORARY_REDIRECT | StatusCode::PERMANENT_REDIRECT => {}
                    _ => {
                        // Not a redirect status code, return the response as is.
                        return Poll::Ready(Ok(policy.finish(res)));
                    }
                };

                // Extract the request body for potential reuse
                let Some(body) = body_repr.take() else {
                    return Poll::Ready(Ok(policy.finish(res)));
                };

                // Get and resolve the Location header
                let Some(location) = res
                    .headers()
                    .get(LOCATION)
                    .and_then(|loc| std::str::from_utf8(loc.as_bytes()).ok())
                    .and_then(|loc| resolve_uri(loc, request.uri()))
                else {
                    return Poll::Ready(Ok(policy.finish(res)));
                };

                // Prepare the attempt for the policy decision
                let attempt = Attempt {
                    status: res.status(),
                    headers: res.headers(),
                    location: &location,
                    previous: request.uri(),
                };

                // Resolve the action, awaiting if it's pending
                let action = match policy.redirect(attempt)? {
                    Action::Pending(future) => {
                        // Save the task and necessary state for next poll
                        *pending_future = Some(Pending {
                            future,
                            location,
                            body,
                            res,
                        });
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    action => action,
                };

                handle_action(
                    cx,
                    RedirectAction {
                        action,
                        future: &mut future,
                        draining,
                        service,
                        policy,
                        request,
                        body,
                        body_repr,
                        res,
                        location,
                    },
                )
            }
        }
    }
}

/// Polls `body` until end-of-stream, an error, or `remaining` bytes are exceeded.
///
/// Returns `Poll::Ready(())` once the body has been fully consumed (so hyper can
/// recycle the underlying connection) or when draining is abandoned due to size
/// or error.
fn poll_drain_body<B>(body: &mut B, remaining: &mut usize, cx: &mut Context<'_>) -> Poll<()>
where
    B: HttpBody + Unpin,
{
    if body.is_end_stream() {
        return Poll::Ready(());
    }
    if let Some(upper) = body.size_hint().upper()
        && upper > *remaining as u64
    {
        return Poll::Ready(());
    }

    while !body.is_end_stream() {
        match Pin::new(&mut *body).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    if data.len() > *remaining {
                        return Poll::Ready(());
                    }
                    *remaining -= data.len();
                }
            }
            Poll::Ready(None | Some(Err(_))) => return Poll::Ready(()),
            Poll::Pending => return Poll::Pending,
        }
    }

    Poll::Ready(())
}

/// Try to resolve a URI reference `relative` against a base URI `base`.
fn resolve_uri(relative: &str, base: &Uri) -> Option<Uri> {
    Url::parse(&base.to_string())
        .ok()?
        .join(relative)
        .map(String::from)
        .ok()?
        .into_uri()
        .ok()
}

/// Handle the response based on its status code
fn drop_payload_headers(headers: &mut HeaderMap) {
    for header in &[
        CONTENT_TYPE,
        CONTENT_LENGTH,
        CONTENT_ENCODING,
        TRANSFER_ENCODING,
    ] {
        headers.remove(header);
    }
}

type RedirectFuturePin<'a, S> =
    Pin<&'a mut Either<<S as Service<Request<Body>>>::Future, Oneshot<S, Request<Body>>>>;

struct RedirectAction<'a, S, B>
where
    S: Service<Request<Body>, Response = Response<B>> + Clone,
{
    action: Action,
    future: &'a mut RedirectFuturePin<'a, S>,
    draining: &'a mut Option<Draining<B>>,
    service: &'a S,
    policy: &'a mut FollowRedirectPolicy,
    request: &'a mut Request<()>,
    body: Body,
    body_repr: &'a mut BodyRepr<Body>,
    res: Response<B>,
    location: Uri,
}

fn handle_action<S, B>(
    cx: &mut Context<'_>,
    redirect: RedirectAction<'_, S, B>,
) -> Poll<Result<Response<B>, S::Error>>
where
    S: Service<Request<Body>, Response = Response<B>> + Clone,
    S::Error: From<BoxError>,
    B: HttpBody + Unpin,
{
    match redirect.action {
        Action::Follow => {
            redirect
                .policy
                .on_follow(&redirect.res, &redirect.location)?;
            *redirect.request.uri_mut() = redirect.location;
            redirect.policy.on_request(redirect.request);
            redirect.body_repr.try_clone_from(&redirect.body);

            let next = redirect.request.clone().map(|_| redirect.body);
            let mut res_body = redirect.res.into_body();
            let mut remaining = MAX_REDIRECT_DRAIN_BYTES;
            if poll_drain_body(&mut res_body, &mut remaining, cx).is_pending() {
                *redirect.draining = Some(Draining {
                    body: res_body,
                    remaining,
                    next,
                });
                return Poll::Pending;
            }
            drop(res_body);

            redirect
                .future
                .set(Either::Right(Oneshot::new(redirect.service.clone(), next)));

            cx.waker().wake_by_ref();
            Poll::Pending
        }
        Action::Stop => Poll::Ready(Ok(redirect.policy.finish(redirect.res))),
        Action::Error(err) => Poll::Ready(Err(err.into())),
        Action::Pending(_) => unreachable!(),
    }
}
