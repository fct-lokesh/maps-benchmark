use dashmap::DashMap;
use reqwest::Client;
use reqwest::{Method, StatusCode, header::HeaderMap};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{collections::HashMap, time::Duration};

// Requested configuration
pub const REQUEST_TIMEOUT_SECS: u64 = 45;
pub const IDLE_CONNECTIONS_PER_HOST: usize = 2;
pub const IDLE_POOL_TIMEOUT_SECS: u64 = 60;
pub const RETRY_AFTER: u64 = 5;

pub const CONNECT_TIMEOUT_SECS: u64 = 10;
pub const READ_TIMEOUT_SECS: u64 = 45;

#[derive(Debug, Clone)]
pub struct AuthEssentials {
    pub key: String,
    pub user_name: String,
    pub passws: String,
    pub last_updated_cycle: usize,
    pub base_url: String,
}


#[derive(Debug, Deserialize)]
pub struct WazuhRulesData {
    pub affected_items: Vec<WazuhRuleMetadata>,
    pub total_affected_items:u32
}

#[derive(Debug, Deserialize)]
pub struct WazuhRuleMetadata {
    pub id: u64,

    pub filename: String,

    #[serde(rename = "mitre", default)]
    pub mitree: Vec<String>,

    #[serde(default)]
    pub groups: Vec<String>,
}

#[derive(Serialize)]
pub struct RulesQuery {
    pub limit: u32,
    pub offset: u32,
}

use thiserror::Error;

#[derive(Debug, Error)]
pub enum RpcManagerError {
    // --------------------------------------------------
    // Authentication configuration
    // --------------------------------------------------
    #[error("Authentication tenant_id `{tenant_id}` was not found")]
    AuthKeyNotFound { tenant_id: String },

    #[error("Invalid authentication configuration for `{key}`: {reason}")]
    InvalidAuthConfig { key: String, reason: String },

    // --------------------------------------------------
    // Authentication and token refresh
    // --------------------------------------------------
    #[error("Authentication failed for `{key}` (HTTP {status}): {body}")]
    AuthenticationFailed {
        key: String,
        status: StatusCode,
        body: String,
    },

    #[error("Authentication response for `{key}` did not contain a valid token")]
    MissingToken { key: String, body: String },

    #[error("Token refresh failed for `{key}`: {reason}")]
    TokenRefreshFailed { key: String, reason: String },

    #[error("Token for `{key}` was rejected after reauthentication")]
    InvalidTokenAfterRefresh { key: String, body: String },

    // --------------------------------------------------
    // Network and transport
    // --------------------------------------------------
    #[error("Request timed out")]
    Timeout {
        #[source]
        source: reqwest::Error,
    },

    #[error("Failed to connect to the API")]
    Connection {
        #[source]
        source: reqwest::Error,
    },

    #[error("HTTP transport failure: {source}")]
    Transport {
        #[source]
        source: reqwest::Error,
    },

    #[error("Failed to read the response body: {source}")]
    ResponseBody {
        #[source]
        source: reqwest::Error,
    },

    // --------------------------------------------------
    // HTTP errors
    // --------------------------------------------------
    #[error("Access denied: {detail}")]
    PermissionDenied {
        detail: String,
        remediation: Option<String>,
        body: String,
    },

    #[error("Rate limited by the API")]
    RateLimited {
        retry_after: Option<Duration>,
        body: String,
    },

    #[error("HTTP {status}: {title:?} - {detail:?}")]
    HttpStatus {
        status: StatusCode,
        title: Option<String>,
        detail: Option<String>,
        remediation: Option<String>,
        error_code: Option<i64>,
        body: String,
    },

    // --------------------------------------------------
    // Wazuh application-level errors
    // --------------------------------------------------
    #[error("operation failed (error={code}): {message:?}")]
    ApiFailure {
        code: i64,
        message: Option<String>,
        body: String,
    },

    #[error(" operation partially succeeded: {message:?}")]
    PartialSuccess {
        message: Option<String>,
        body: String,
    },

    #[error(" returned an unsupported error code: {code}")]
    UnknownApiErrorCode {
        code: i64,
        message: Option<String>,
        body: String,
    },

    #[error(" response is missing the `error` field")]
    MissingErrorCode { body: String },

    // --------------------------------------------------
    // JSON deserialization
    // --------------------------------------------------
    #[error("Invalid response JSON: {source}")]
    InvalidJson {
        #[source]
        source: serde_json::Error,
        body: String,
    },

    #[error("Response does not match the expected DTO: {source}")]
    Deserialization {
        #[source]
        source: serde_json::Error,
        body: String,
    },
}

#[derive(Debug, Deserialize)]
pub struct WazuhStandard200Response<T> {
    pub data: T,
    pub message: Option<String>,
    pub error: i64,
}

#[derive(Debug, Deserialize, Default)]
pub struct WazuhHttpErrorBody {
    pub title: Option<String>,
    pub detail: Option<String>,
    pub remediation: Option<String>,
    pub error: Option<i64>,

    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

#[derive(Debug, Deserialize)]
pub struct WazuhAuthfResponseInner {
    pub token: String,
}

pub struct RpcManager {
    client: Client,
    auth_key_mapper: DashMap<String, AuthEssentials>,
    auth_uri: String,
}

impl RpcManager {
    pub fn new(auth_uri: String) -> Result<Self, reqwest::Error> {
        Self::new_with(
            auth_uri,
            REQUEST_TIMEOUT_SECS,
            CONNECT_TIMEOUT_SECS,
            IDLE_CONNECTIONS_PER_HOST,
            IDLE_POOL_TIMEOUT_SECS,
        )
    }

    pub fn new_with(
        auth_uri: String,
        req_timeout: u64,
        conn_timeout: u64,
        poll_max_idle_per_host: usize,
        poll_idle_timeout_sec: u64,
    ) -> Result<Self, reqwest::Error> {
        let client = Client::builder()
            .timeout(Duration::from_secs(req_timeout))
            .connect_timeout(Duration::from_secs(conn_timeout))
            .pool_max_idle_per_host(poll_max_idle_per_host)
            .pool_idle_timeout(Duration::from_secs(poll_idle_timeout_sec))
            .tcp_nodelay(true)
            .tls_danger_accept_invalid_certs(true)
            .build()?;

        Ok(Self {
            client,
            auth_key_mapper: DashMap::new(),
            auth_uri,
        })
    }

    // --------------------------------------------------
    // Credential registration
    // --------------------------------------------------

    pub fn register_auth(
        &self,
        tenant_id: &str,
        mut auth: AuthEssentials,
    ) -> Result<(), RpcManagerError> {
        let tenant_id = tenant_id.trim();

        // Validate tenant ID.
        if tenant_id.is_empty() {
            return Err(RpcManagerError::InvalidAuthConfig {
                key: tenant_id.to_owned(),
                reason: "Tenant ID cannot be empty".to_owned(),
            });
        }

        // Validate and normalize the base URL.
        let base_url = auth.base_url.trim();

        if base_url.is_empty() {
            return Err(RpcManagerError::InvalidAuthConfig {
                key: tenant_id.to_owned(),
                reason: "Base URL cannot be empty".to_owned(),
            });
        }

        let parsed_url =
            reqwest::Url::parse(base_url).map_err(|err| RpcManagerError::InvalidAuthConfig {
                key: tenant_id.to_owned(),
                reason: format!("Invalid base URL: {err}"),
            })?;

        if !matches!(parsed_url.scheme(), "http" | "https")
            || parsed_url.host_str().is_none()
            || parsed_url.query().is_some()
            || parsed_url.fragment().is_some()
        {
            return Err(RpcManagerError::InvalidAuthConfig {
                key: tenant_id.to_owned(),
                reason: "Base URL must contain a valid HTTP(S) URL without a query or fragment"
                    .to_owned(),
            });
        }

        // Validate authentication credentials.
        if auth.user_name.trim().is_empty() || auth.passws.is_empty() {
            return Err(RpcManagerError::InvalidAuthConfig {
                key: tenant_id.to_owned(),
                reason: "Username or password is missing".to_owned(),
            });
        }

        // Normalize the URL and store the validated configuration.
        auth.base_url = parsed_url.as_str().trim_end_matches('/').to_owned();

        // The session token may initially be empty.
        // Authentication will populate it when required.
        self.auth_key_mapper.insert(tenant_id.to_owned(), auth);

        Ok(())
    }

    pub fn remove_auth(&self, key: &str) {
        self.auth_key_mapper.remove(key);
    }

    pub fn fetch_auth_meta(&self, tenent_id: &str) -> Result<AuthEssentials, RpcManagerError> {
        self.auth_key_mapper
            .get(tenent_id)
            .map(|entry| entry.value().clone())
            .ok_or_else(|| RpcManagerError::AuthKeyNotFound {
                tenant_id: tenent_id.to_owned(),
            })
    }

    async fn authenticate(&self, tenant_id: &str) -> Result<String, RpcManagerError> {
        let auth = self.fetch_auth_meta(tenant_id)?;

        let auth_url = format!(
            "{}/{}",
            auth.base_url.trim_end_matches('/'),
            self.auth_uri.trim_start_matches('/'),
        );

        let response = self
            .client
            .post(&auth_url)
            .basic_auth(&auth.user_name, Some(&auth.passws))
            .send()
            .await
            .map_err(Self::map_request_error)?;

        let status = response.status();
        let body = response.text().await.map_err(Self::map_body_error)?;

        if !status.is_success() {
            return Err(RpcManagerError::AuthenticationFailed {
                key: tenant_id.to_owned(),
                status,
                body,
            });
        }

        let envelope: WazuhStandard200Response<WazuhAuthfResponseInner> =
            serde_json::from_str(&body).map_err(|source| RpcManagerError::InvalidJson {
                source,
                body: body.clone(),
            })?;

        if envelope.error != 0 {
            return Err(RpcManagerError::AuthenticationFailed {
                key: tenant_id.to_owned(),
                status,
                body,
            });
        }

        let token = envelope.data.token;

        if let Some(mut essentials) = self.auth_key_mapper.get_mut(tenant_id) {
            essentials.key = token.clone();
        } else {
            return Err(RpcManagerError::AuthKeyNotFound {
                tenant_id: tenant_id.to_owned(),
            });
        }

        Ok(token)
    }

    // --------------------------------------------------
    // HTTP request execution
    // --------------------------------------------------

    async fn send_once<Q, B>(
        &self,
        method: &Method,
        url: &str,
        token: &str,
        query: Option<&Q>,
        body: Option<&B>,
    ) -> Result<(StatusCode, HeaderMap, String), RpcManagerError>
    where
        Q: Serialize + Sync + ?Sized,
        B: Serialize + Sync + ?Sized,
    {
        let mut request = self.client.request(method.clone(), url).bearer_auth(token);

        if let Some(query) = query {
            request = request.query(query);
        }

        if let Some(body) = body {
            request = request.json(body);
        }

        let response = request.send().await.map_err(Self::map_request_error)?;

        let status = response.status();
        let headers = response.headers().clone();

        let body = response.text().await.map_err(Self::map_body_error)?;

        Ok((status, headers, body))
    }

    pub async fn request<T, Q, B>(
        &self,
        tenant_id: &str,
        method: Method,
        uri: &str,
        query: Option<&Q>,
        body: Option<&B>,
    ) -> Result<WazuhStandard200Response<T>, RpcManagerError>
    where
        T: DeserializeOwned,
        Q: Serialize + Sync + ?Sized,
        B: Serialize + Sync + ?Sized,
    {
        let auth_ess = self.fetch_auth_meta(tenant_id)?;

        let url = format!(
            "{}/{}",
            auth_ess.base_url.trim_end_matches('/'),
            uri.trim_start_matches('/')
        );

        let token = auth_ess.key;

        let (status, headers, response_body) =
            self.send_once(&method, &url, &token, query, body).await?;

        if Self::is_invalid_token(status, &response_body) {
            let retry_token = self.authenticate(tenant_id).await.map_err(|error| {
                RpcManagerError::TokenRefreshFailed {
                    key: tenant_id.to_owned(),
                    reason: error.to_string(),
                }
            })?;

            // Retry with the same URI, query parameters, and body.
            let (retry_status, retry_headers, retry_body) = self
                .send_once(&method, &url, &retry_token, query, body)
                .await?;

            if Self::is_invalid_token(retry_status, &retry_body) {
                return Err(RpcManagerError::InvalidTokenAfterRefresh {
                    key: tenant_id.to_owned(),
                    body: retry_body,
                });
            }

            return Self::classify_response(retry_status, &retry_headers, &retry_body);
        }

        Self::classify_response(status, &headers, &response_body)
    }

    // --------------------------------------------------
    // Response classification
    // --------------------------------------------------

    fn is_invalid_token(status: StatusCode, _body: &str) -> bool {
        // if status != StatusCode::UNAUTHORIZED {
        //     return false;
        // }

        // serde_json::from_str::<WazuhHttpErrorBody>(body)
        //     .ok()
        //     .and_then(|error| error.detail)
        //     .is_some_and(|detail| {
        //         detail.trim().eq_ignore_ascii_case("invalid token")
        //     })
        status == StatusCode::UNAUTHORIZED
    }

    fn classify_response<T>(
        status: StatusCode,
        headers: &HeaderMap,
        body: &str,
    ) -> Result<WazuhStandard200Response<T>, RpcManagerError>
    where
        T: DeserializeOwned,
    {
        if !status.is_success() {
            return Err(Self::classify_http_error(status, headers, body));
        }

        // Normal path: deserialize the complete response into T.
        match serde_json::from_str::<WazuhStandard200Response<T>>(body) {
            Ok(response) if response.error == 0 => Ok(response),

            Ok(response) => Err(Self::classify_api_error(
                response.error,
                response.message,
                body.to_owned(),
            )),

            Err(deserialize_error) => {
                // Fallback is only used when full deserialization fails.
                let raw: Value =
                    serde_json::from_str(body).map_err(|source| RpcManagerError::InvalidJson {
                        source,
                        body: body.to_owned(),
                    })?;

                if let Some(code) = raw.get("error").and_then(Value::as_i64) {
                    let message = raw
                        .get("message")
                        .and_then(Value::as_str)
                        .map(str::to_owned);

                    if code != 0 {
                        return Err(Self::classify_api_error(code, message, body.to_owned()));
                    }

                    return Err(RpcManagerError::Deserialization {
                        source: deserialize_error,
                        body: body.to_owned(),
                    });
                }

                if raw.get("data").is_some() {
                    return Err(RpcManagerError::MissingErrorCode {
                        body: body.to_owned(),
                    });
                }

                Err(RpcManagerError::Deserialization {
                    source: deserialize_error,
                    body: body.to_owned(),
                })
            }
        }
    }

    fn classify_api_error(code: i64, message: Option<String>, body: String) -> RpcManagerError {
        match code {
            1 => RpcManagerError::ApiFailure {
                code,
                message,
                body,
            },

            2 => RpcManagerError::PartialSuccess { message, body },

            _ => RpcManagerError::UnknownApiErrorCode {
                code,
                message,
                body,
            },
        }
    }

    fn classify_http_error(
        status: StatusCode,
        _headers: &HeaderMap,
        body: &str,
    ) -> RpcManagerError {
        let parsed = serde_json::from_str::<WazuhHttpErrorBody>(body).unwrap_or_default();

        if status == StatusCode::FORBIDDEN {
            return RpcManagerError::PermissionDenied {
                detail: parsed.detail.unwrap_or_else(|| body.to_owned()),
                remediation: parsed.remediation,
                body: body.to_owned(),
            };
        }

        if status == StatusCode::TOO_MANY_REQUESTS {
            let retry_after = Some(Duration::from_secs(RETRY_AFTER));

            return RpcManagerError::RateLimited {
                retry_after,
                body: body.to_owned(),
            };
        }

        RpcManagerError::HttpStatus {
            status,
            title: parsed.title,
            detail: parsed.detail,
            remediation: parsed.remediation,
            error_code: parsed.error,
            body: body.to_owned(),
        }
    }

    // --------------------------------------------------
    // reqwest error mapping
    // --------------------------------------------------

    fn map_request_error(source: reqwest::Error) -> RpcManagerError {
        if source.is_timeout() {
            RpcManagerError::Timeout { source }
        } else if source.is_connect() {
            RpcManagerError::Connection { source }
        } else {
            RpcManagerError::Transport { source }
        }
    }

    fn map_body_error(source: reqwest::Error) -> RpcManagerError {
        if source.is_timeout() {
            RpcManagerError::Timeout { source }
        } else {
            RpcManagerError::ResponseBody { source }
        }
    }
}
