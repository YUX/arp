use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("database error: {0}")]
    DbError(String),
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("unauthorized")]
    Unauthorized,
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("not found")]
    NotFound,
    #[error("too many requests")]
    RateLimited,
}

impl From<rusqlite::Error> for RelayError {
    fn from(error: rusqlite::Error) -> Self {
        Self::DbError(error.to_string())
    }
}

impl IntoResponse for RelayError {
    fn into_response(self) -> Response {
        let (status, code) = match &self {
            RelayError::Conflict(_) => (StatusCode::CONFLICT, "conflict"),
            RelayError::DbError(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
            RelayError::BadRequest(_) => (StatusCode::BAD_REQUEST, "bad_request"),
            RelayError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
            RelayError::Forbidden(_) => (StatusCode::FORBIDDEN, "forbidden"),
            RelayError::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            RelayError::RateLimited => (StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
        };
        // Never include DB error text: it could echo row contents.
        let message = match &self {
            RelayError::DbError(_) => "internal error".to_string(),
            other => other.to_string(),
        };
        (status, Json(json!({"error": code, "message": message}))).into_response()
    }
}
