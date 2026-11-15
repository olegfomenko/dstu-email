//! The operations table: method, path, caller and body kinds of every operation under `/v1`.

/// Who may call an operation and what it carries (transport rules 5 and 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caller {
    /// Any client, no session token.
    Anyone,
    /// A user with `Authorization: Bearer <token>`.
    Session,
    /// The CA, no session; the content is signed by the CA key.
    Ca,
}

/// What a request or response body is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body {
    /// One DER value, `application/x-der`.
    Der,
    /// Blob bytes, `application/octet-stream`.
    Blob,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Endpoint {
    GetChallenge,
    SubmitAuthResponse,
    LookupCertificates,
    SubmitMessage,
    UploadBlob,
    ListMessages,
    FetchMessage,
    FetchBlob,
    UploadCertificates,
    UploadCrl,
}

impl Endpoint {
    pub const ALL: [Endpoint; 10] = [
        Endpoint::GetChallenge,
        Endpoint::SubmitAuthResponse,
        Endpoint::LookupCertificates,
        Endpoint::SubmitMessage,
        Endpoint::UploadBlob,
        Endpoint::ListMessages,
        Endpoint::FetchMessage,
        Endpoint::FetchBlob,
        Endpoint::UploadCertificates,
        Endpoint::UploadCrl,
    ];

    pub fn method(self) -> &'static str {
        match self {
            Endpoint::UploadBlob => "PUT",
            _ => "POST",
        }
    }

    /// The fixed path; *Upload blob* has the blob id in it, see [`Endpoint::upload_blob_path`].
    pub fn path(self) -> &'static str {
        match self {
            Endpoint::GetChallenge => "/v1/auth/challenge",
            Endpoint::SubmitAuthResponse => "/v1/auth/response",
            Endpoint::LookupCertificates => "/v1/certificates/lookup",
            Endpoint::SubmitMessage => "/v1/messages",
            Endpoint::UploadBlob => "/v1/blobs/{blobId}",
            Endpoint::ListMessages => "/v1/messages/list",
            Endpoint::FetchMessage => "/v1/messages/fetch",
            Endpoint::FetchBlob => "/v1/blobs/fetch",
            Endpoint::UploadCertificates => "/v1/ca/certificates",
            Endpoint::UploadCrl => "/v1/ca/crl",
        }
    }

    /// `/v1/blobs/<blobId as 32 lowercase hex digits>`.
    pub fn upload_blob_path(blob_id: &protocol::keys::BlobId) -> String {
        let mut s = String::with_capacity(10 + 32);
        s.push_str("/v1/blobs/");
        for b in blob_id {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    /// The blob id of an *Upload blob* path, if it is one.
    pub fn parse_upload_blob_path(path: &str) -> Option<protocol::keys::BlobId> {
        let hex = path.strip_prefix("/v1/blobs/")?;
        if hex.len() != 32
            || !hex
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        {
            return None;
        }
        let mut id = [0u8; 16];
        for (i, pair) in hex.as_bytes().chunks(2).enumerate() {
            id[i] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
        }
        Some(id)
    }

    pub fn caller(self) -> Caller {
        match self {
            Endpoint::GetChallenge | Endpoint::SubmitAuthResponse => Caller::Anyone,
            Endpoint::UploadCertificates | Endpoint::UploadCrl => Caller::Ca,
            _ => Caller::Session,
        }
    }

    pub fn request_body(self) -> Body {
        match self {
            Endpoint::UploadBlob => Body::Blob,
            _ => Body::Der,
        }
    }

    pub fn response_body(self) -> Body {
        match self {
            Endpoint::FetchBlob => Body::Blob,
            _ => Body::Der,
        }
    }

    /// The largest request body the server reads for this operation (transport rule 9).
    pub fn max_request_body(self) -> usize {
        match self {
            Endpoint::SubmitMessage => crate::limits::MAX_SUBMIT_MESSAGE_BODY,
            Endpoint::UploadBlob => crate::limits::MAX_BLOB,
            _ => crate::limits::MAX_DER_BODY,
        }
    }
}
