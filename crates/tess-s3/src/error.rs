//! S3 errors: a code, an HTTP status and a message, sent as S3's XML
//! error document.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Error {
    pub code: &'static str,
    pub status: u16,
    pub message: String,
}

impl fmt::Display for S3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}): {}", self.code, self.status, self.message)
    }
}

impl std::error::Error for S3Error {}

macro_rules! errors {
    ($($fn:ident $code:literal $status:literal $msg:literal;)*) => {
        impl S3Error {
            $(
                pub fn $fn() -> Self {
                    Self { code: $code, status: $status, message: $msg.into() }
                }
            )*
        }
    };
}

errors! {
    access_denied "AccessDenied" 403 "Access Denied";
    bad_digest "BadDigest" 400 "The Content-MD5 or checksum you specified did not match what we received.";
    bucket_exists "BucketAlreadyExists" 409 "The requested bucket name is not available.";
    bucket_owned "BucketAlreadyOwnedByYou" 409 "Your previous request to create the named bucket succeeded and you already own it.";
    bucket_not_empty "BucketNotEmpty" 409 "The bucket you tried to delete is not empty.";
    entity_too_large "EntityTooLarge" 400 "Your proposed upload exceeds the maximum allowed object size.";
    entity_too_small "EntityTooSmall" 400 "Your proposed upload is smaller than the minimum allowed object size.";
    incomplete_body "IncompleteBody" 400 "You did not provide the number of bytes specified by the Content-Length HTTP header.";
    internal "InternalError" 500 "We encountered an internal error. Please try again.";
    invalid_access_key "InvalidAccessKeyId" 403 "The AWS access key Id you provided does not exist in our records.";
    invalid_bucket_name "InvalidBucketName" 400 "The specified bucket is not valid.";
    invalid_digest "InvalidDigest" 400 "The Content-MD5 or checksum you specified is not valid.";
    invalid_part "InvalidPart" 400 "One or more of the specified parts could not be found.";
    invalid_part_order "InvalidPartOrder" 400 "The list of parts was not in ascending order.";
    invalid_part_number "InvalidPartNumber" 416 "The requested partnumber is not satisfiable";
    invalid_range "InvalidRange" 416 "The requested range is not satisfiable";
    key_too_long "KeyTooLongError" 400 "Your key is too long";
    malformed_xml "MalformedXML" 400 "The XML you provided was not well-formed or did not validate against our published schema.";
    metadata_too_large "MetadataTooLarge" 400 "Your metadata headers exceed the maximum allowed metadata size.";
    method_not_allowed "MethodNotAllowed" 405 "The specified method is not allowed against this resource.";
    missing_content_length "MissingContentLength" 411 "You must provide the Content-Length HTTP header.";
    no_such_bucket "NoSuchBucket" 404 "The specified bucket does not exist";
    no_such_key "NoSuchKey" 404 "The specified key does not exist.";
    no_such_upload "NoSuchUpload" 404 "The specified upload does not exist.";
    not_implemented "NotImplemented" 501 "A header or operation you provided implies functionality that is not implemented.";
    not_modified "NotModified" 304 "Not Modified";
    precondition_failed "PreconditionFailed" 412 "At least one of the preconditions you specified did not hold.";
    signature_mismatch "SignatureDoesNotMatch" 403 "The request signature we calculated does not match the signature you provided. Check your key and signing method.";
    sha256_mismatch "XAmzContentSHA256Mismatch" 400 "The provided 'x-amz-content-sha256' header does not match what was computed.";
    time_skewed "RequestTimeTooSkewed" 403 "The difference between the request time and the current time is too large.";
    unavailable "ServiceUnavailable" 503 "Please reduce your request rate.";
}

impl S3Error {
    /// `InvalidArgument` (400) with a message of its own.
    pub fn invalid_argument(msg: impl Into<String>) -> Self {
        Self {
            code: "InvalidArgument",
            status: 400,
            message: msg.into(),
        }
    }

    /// `InvalidRequest` (400) with a message of its own.
    pub fn invalid_request(msg: impl Into<String>) -> Self {
        Self {
            code: "InvalidRequest",
            status: 400,
            message: msg.into(),
        }
    }

    /// `AuthorizationHeaderMalformed` / `AuthorizationQueryParametersError`.
    pub fn auth_malformed(msg: impl Into<String>) -> Self {
        Self {
            code: "AuthorizationHeaderMalformed",
            status: 400,
            message: msg.into(),
        }
    }

    pub fn with_message(mut self, msg: impl Into<String>) -> Self {
        self.message = msg.into();
        self
    }

    /// The XML error document.
    pub fn to_xml(&self, resource: &str, request_id: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>{}</Code><Message>{}</Message><Resource>{}</Resource><RequestId>{}</RequestId></Error>",
            self.code,
            crate::xml::escape(&self.message),
            crate::xml::escape(resource),
            crate::xml::escape(request_id)
        )
    }
}
