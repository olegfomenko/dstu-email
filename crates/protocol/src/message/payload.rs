//! `Payload`, `Body` and `AttachmentRef` of 5.6.4, with the field checks of the tables there.

use der::asn1::{GeneralizedTime, OctetString};
use der::Sequence;

use crate::error::{require, Result};
use crate::keys::{self, BlobId, MessageId, UserId};
use crate::message::outer::OuterHeader;

pub const VERSION: u8 = 1;
pub const SUITE_ID: u8 = 1;
pub const BODY_MEDIA_TYPE: &str = "text/plain; charset=utf-8";

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Payload {
    pub version: u8,
    pub suite_id: u8,
    pub message_id: OctetString,
    pub from: OctetString,
    pub to: Vec<OctetString>,
    pub date: GeneralizedTime,
    pub subject: String,
    pub body: Body,
    pub attachments: Vec<AttachmentRef>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Body {
    pub media_type: String,
    pub content: OctetString,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct AttachmentRef {
    pub index: u32,
    pub blob_id: OctetString,
    pub name: String,
    pub media_type: String,
    pub size: u64,
    pub key: OctetString,
    pub iv: OctetString,
    pub blob_hash: OctetString,
}

/// An attachment as the sender describes it, before encoding.
pub struct Attachment<'a> {
    pub blob_id: &'a BlobId,
    pub name: &'a str,
    pub media_type: &'a str,
    pub size: u64,
    pub key: &'a [u8; 32],
    pub iv: &'a [u8; 32],
    pub blob_hash: &'a [u8; 32],
}

impl Payload {
    /// A `Payload` with the fixed values of 5.12.4 and a plain-text body.
    pub fn new(
        message_id: &MessageId,
        from: &UserId,
        to: &[UserId],
        date: GeneralizedTime,
        subject: &str,
        body_text: &str,
        attachments: &[Attachment<'_>],
    ) -> Result<Payload> {
        let os = |b: &[u8]| OctetString::new(b);
        Ok(Payload {
            version: VERSION,
            suite_id: SUITE_ID,
            message_id: os(message_id)?,
            from: os(from)?,
            to: to.iter().map(|u| os(u)).collect::<der::Result<_>>()?,
            date,
            subject: subject.to_owned(),
            body: Body {
                media_type: BODY_MEDIA_TYPE.to_owned(),
                content: os(body_text.as_bytes())?,
            },
            attachments: attachments
                .iter()
                .enumerate()
                .map(|(i, a)| {
                    Ok(AttachmentRef {
                        index: i as u32,
                        blob_id: os(a.blob_id)?,
                        name: a.name.to_owned(),
                        media_type: a.media_type.to_owned(),
                        size: a.size,
                        key: os(a.key)?,
                        iv: os(a.iv)?,
                        blob_hash: os(a.blob_hash)?,
                    })
                })
                .collect::<der::Result<_>>()?,
        })
    }

    /// The invariants of 5.6.4 that stand on their own: fixed values, sizes, `to` non-empty,
    /// attachment indexes from 0 in order, media type of the body.
    pub fn check(&self) -> Result<Checked> {
        require(self.version == VERSION, "Payload.version")?;
        require(self.suite_id == SUITE_ID, "Payload.suiteId")?;
        require(!self.to.is_empty(), "Payload.to empty")?;
        require(self.body.media_type == BODY_MEDIA_TYPE, "Body.mediaType")?;
        let mut blob_ids = Vec::with_capacity(self.attachments.len());
        for (i, a) in self.attachments.iter().enumerate() {
            require(a.index as usize == i, "AttachmentRef.index")?;
            keys::fixed::<32>(&a.key, "AttachmentRef.key length")?;
            keys::fixed::<32>(&a.iv, "AttachmentRef.iv length")?;
            keys::fixed::<32>(&a.blob_hash, "AttachmentRef.blobHash length")?;
            blob_ids.push(keys::fixed(&a.blob_id, "AttachmentRef.blobId length")?);
        }
        let to: Vec<UserId> = self
            .to
            .iter()
            .map(|u| keys::fixed(u, "Payload.to length"))
            .collect::<Result<_>>()?;
        let mut unique = to.clone();
        unique.sort_unstable();
        unique.dedup();
        require(unique.len() == to.len(), "Payload.to repeated")?;
        Ok(Checked {
            message_id: keys::fixed(&self.message_id, "Payload.messageId length")?,
            from: keys::fixed(&self.from, "Payload.from length")?,
            to,
            blob_ids,
        })
    }
}

/// The typed fields of a checked payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub message_id: MessageId,
    pub from: UserId,
    pub to: Vec<UserId>,
    pub blob_ids: Vec<BlobId>,
}

impl Checked {
    /// 5.8.1 check 8: `version`, `suiteId`, `messageId` equal the outer values, `to ∪ {from}` is
    /// the outer `recipients` as a set, attachment `blobId`s in index order equal the outer
    /// `blobIds`.
    pub fn matches_header(&self, header: &OuterHeader) -> Result<()> {
        let h = header.check()?;
        require(
            self.message_id == h.message_id,
            "messageId differs from OuterHeader",
        )?;
        let mut expected: Vec<UserId> = self.to.clone();
        if !expected.contains(&self.from) {
            expected.push(self.from);
        }
        expected.sort_unstable();
        let mut actual = h.recipients.clone();
        actual.sort_unstable();
        require(
            expected == actual,
            "recipients differ from Payload.to ∪ {from}",
        )?;
        require(
            self.blob_ids == h.blob_ids,
            "blobIds differ from attachments",
        )
    }
}
