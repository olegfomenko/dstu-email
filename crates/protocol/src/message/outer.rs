//! `OuterEnvelope` and `OuterHeader` of 5.6.1.

use der::asn1::{Any, OctetString};
use der::{Decode, Encode, Sequence};

use crate::cms::{ContentInfo, EnvelopedData};
use crate::error::{require, Result};
use crate::keys::{self, BlobId, MessageId, UserId};
use crate::pki::algs;

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct OuterEnvelope {
    pub header: OuterHeader,
    pub content: ContentInfo,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct OuterHeader {
    pub version: u8,
    pub suite_id: u8,
    pub message_id: OctetString,
    pub recipients: Vec<OctetString>,
    pub blob_ids: Vec<OctetString>,
}

/// The typed fields of a checked header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub message_id: MessageId,
    pub recipients: Vec<UserId>,
    pub blob_ids: Vec<BlobId>,
}

impl OuterHeader {
    pub fn new(
        message_id: &MessageId,
        recipients: &[UserId],
        blob_ids: &[BlobId],
    ) -> Result<OuterHeader> {
        Ok(OuterHeader {
            version: crate::message::payload::VERSION,
            suite_id: crate::message::payload::SUITE_ID,
            message_id: OctetString::new(message_id.as_slice())?,
            recipients: recipients
                .iter()
                .map(|u| OctetString::new(u.as_slice()))
                .collect::<der::Result<_>>()?,
            blob_ids: blob_ids
                .iter()
                .map(|b| OctetString::new(b.as_slice()))
                .collect::<der::Result<_>>()?,
        })
    }

    /// Fixed values and sizes of 5.6.1; `recipients` non-empty.
    pub fn check(&self) -> Result<Checked> {
        require(
            self.version == crate::message::payload::VERSION,
            "OuterHeader.version",
        )?;
        require(
            self.suite_id == crate::message::payload::SUITE_ID,
            "OuterHeader.suiteId",
        )?;
        require(!self.recipients.is_empty(), "OuterHeader.recipients empty")?;
        Ok(Checked {
            message_id: keys::fixed(&self.message_id, "OuterHeader.messageId length")?,
            recipients: self
                .recipients
                .iter()
                .map(|u| keys::fixed(u, "OuterHeader.recipients length"))
                .collect::<Result<_>>()?,
            blob_ids: self
                .blob_ids
                .iter()
                .map(|b| keys::fixed(b, "OuterHeader.blobIds length"))
                .collect::<Result<_>>()?,
        })
    }
}

impl OuterEnvelope {
    /// `content = ContentInfo { id-envelopedData, [0] EnvelopedData }`.
    pub fn new(header: OuterHeader, enveloped: &EnvelopedData) -> Result<OuterEnvelope> {
        Ok(OuterEnvelope {
            header,
            content: ContentInfo {
                content_type: algs::ID_ENVELOPED_DATA,
                content: Any::encode_from(enveloped)?,
            },
        })
    }

    /// The `EnvelopedData` inside; the content type must be `id-envelopedData`.
    pub fn enveloped_data(&self) -> Result<EnvelopedData> {
        require(
            self.content.content_type == algs::ID_ENVELOPED_DATA,
            "OuterEnvelope.content.contentType",
        )?;
        Ok(EnvelopedData::from_der(&self.content.content.to_der()?)?)
    }
}
