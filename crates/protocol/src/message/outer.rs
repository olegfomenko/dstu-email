//! `OuterEnvelope` and `OuterHeader` of 5.6.1.

use der::asn1::OctetString;
use der::Sequence;

use crate::asn1::{self, fixed, fixed_all};
use crate::cms::{ContentInfo, EnvelopedData};
use crate::error::{require, Result};
use crate::keys::{BlobId, MessageId, UserId};
use crate::message::payload::{SUITE_ID, VERSION};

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
pub struct CheckedHeader {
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
            version: VERSION,
            suite_id: SUITE_ID,
            message_id: OctetString::new(message_id.as_slice())?,
            recipients: asn1::octets(recipients)?,
            blob_ids: asn1::octets(blob_ids)?,
        })
    }

    /// Fixed values and sizes of 5.6.1; `recipients` non-empty.
    pub fn check(&self) -> Result<CheckedHeader> {
        require(self.version == VERSION, "OuterHeader.version")?;
        require(self.suite_id == SUITE_ID, "OuterHeader.suiteId")?;
        require(!self.recipients.is_empty(), "OuterHeader.recipients empty")?;
        Ok(CheckedHeader {
            message_id: fixed(&self.message_id, "OuterHeader.messageId length")?,
            recipients: fixed_all(&self.recipients, "OuterHeader.recipients length")?,
            blob_ids: fixed_all(&self.blob_ids, "OuterHeader.blobIds length")?,
        })
    }
}

impl OuterEnvelope {
    /// `content = ContentInfo { id-envelopedData, [0] EnvelopedData }`.
    pub fn new(header: OuterHeader, enveloped: &EnvelopedData) -> Result<OuterEnvelope> {
        Ok(OuterEnvelope {
            header,
            content: ContentInfo::enveloped(enveloped)?,
        })
    }

    /// The `EnvelopedData` inside, in strict DER; the content type must be `id-envelopedData`.
    pub fn enveloped_data(&self) -> Result<EnvelopedData> {
        self.content.enveloped_data()
    }
}
