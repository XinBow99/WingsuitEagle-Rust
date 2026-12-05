//! Friends and joined chats, as linejs's `fetchUsers` and
//! `fetchJoinedChats`.

use linejs_thrift::Protocol;
use linejs_types::{
	Chat, F61_EnumC10204a0, GetContactV3Target, GetContactsV3Request, GetContactsV3Response,
	GetUserFriendIdsRequest, GetUserFriendIdsResponse, Pb1_V7, getContactsV3_args, getUserFriendIds_args,
};

use crate::{Client, Error, Result};

/// RelationService.
pub const RELATION_PATH: &str = "/RE4";
const PROTOCOL: Protocol = Protocol::Compact;
/// getChats and getContactsV3 refuse more mids per call (INVALID_LENGTH).
const BATCH: usize = 100;

/// A friend, by the name the account sees.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Friend {
	pub mid: String,
	/// The nickname the account gave the friend, or else the friend's own
	/// profile name.
	pub display_name: String,
	pub status_message: Option<String>,
}

impl Client {
	/// The groups and rooms the account is a member of.
	pub async fn fetch_joined_chats(&self) -> Result<Vec<Chat>> {
		let joined = self.talk().get_all_chat_mids(true, false).await?;
		let mids = joined.member_chat_mids.unwrap_or_default();
		let mut chats = Vec::with_capacity(mids.len());
		for batch in mids.chunks(BATCH) {
			let batch: Vec<&str> = batch.iter().map(String::as_str).collect();
			chats.extend(self.talk().get_chats(&batch, false, false).await?.chats.unwrap_or_default());
		}
		Ok(chats)
	}

	/// The account's friends, blocked ones included.
	///
	/// Uses RelationService's `getContactsV3`, and falls back to
	/// `getContactsV2` and then one `getContact` per friend where the
	/// server says the method is "not capable", as linejs does.
	pub async fn fetch_friends(&self) -> Result<Vec<Friend>> {
		let mids = self.friend_mids().await?;
		if mids.is_empty() {
			return Ok(Vec::new());
		}
		match self.friends_v3(&mids).await {
			Err(e) if not_capable(&e) => {}
			result => return result,
		}
		match self.friends_v2(&mids).await {
			Ok(friends) if !friends.is_empty() => return Ok(friends),
			Ok(_) => {}
			Err(e) if not_capable(&e) => {}
			Err(e) => return Err(e),
		}
		let mut friends = Vec::new();
		for mid in &mids {
			// Skip friends that cannot be looked up, as linejs does.
			if let Ok(contact) = self.talk().get_contact(mid).await {
				friends.push(Friend {
					mid: mid.clone(),
					display_name: contact
						.display_name_overridden
						.filter(|n| !n.is_empty())
						.or(contact.display_name)
						.unwrap_or_default(),
					status_message: contact.status_message.filter(|s| !s.is_empty()),
				});
			}
		}
		Ok(friends)
	}

	async fn friend_mids(&self) -> Result<Vec<String>> {
		let mut mids = Vec::new();
		let mut page: Option<String> = None;
		loop {
			let args = getUserFriendIds_args {
				request: Some(GetUserFriendIdsRequest {
					user_page_token: page.clone(),
					block_status: Some(F61_EnumC10204a0::ALL),
				}),
			};
			let res: GetUserFriendIdsResponse =
				self.call(RELATION_PATH, PROTOCOL, "getUserFriendIds", &args).await?;
			mids.extend(res.user_friend_mids.unwrap_or_default());
			match res.next_user_page_token.filter(|t| !t.is_empty()) {
				Some(next) if Some(&next) != page.as_ref() => page = Some(next),
				_ => return Ok(mids),
			}
		}
	}

	async fn friends_v3(&self, mids: &[String]) -> Result<Vec<Friend>> {
		let mut friends = Vec::with_capacity(mids.len());
		for batch in mids.chunks(BATCH) {
			let args = getContactsV3_args {
				request: Some(GetContactsV3Request {
					target_users: Some(
						batch
							.iter()
							.map(|mid| GetContactV3Target { target_user_mid: Some(mid.clone()) })
							.collect(),
					),
					sync_reason: Some(Pb1_V7::AUTO_REPAIR),
					check_user_status_strictly: None,
				}),
			};
			let res: GetContactsV3Response =
				self.call(RELATION_PATH, PROTOCOL, "getContactsV3", &args).await?;
			for contact in res.responses.unwrap_or_default() {
				let Some(mid) = contact.target_user_mid else { continue };
				let profile = contact.target_profile_detail.unwrap_or_default();
				let nickname = contact.friend_detail.and_then(|f| f.user).and_then(|u| u.overridden_name);
				friends.push(Friend {
					mid,
					display_name: nickname
						.filter(|n| !n.is_empty())
						.or(profile.profile_name)
						.unwrap_or_default(),
					status_message: profile.status_message.and_then(|s| s.content).filter(|s| !s.is_empty()),
				});
			}
		}
		Ok(friends)
	}

	async fn friends_v2(&self, mids: &[String]) -> Result<Vec<Friend>> {
		let mut friends = Vec::with_capacity(mids.len());
		for batch in mids.chunks(BATCH) {
			let batch: Vec<&str> = batch.iter().map(String::as_str).collect();
			let res = self.talk().get_contacts_v2(&batch).await?;
			for (mid, entry) in res.contacts.unwrap_or_default() {
				let contact = entry.contact.unwrap_or_default();
				friends.push(Friend {
					mid,
					display_name: contact
						.display_name_overridden
						.filter(|n| !n.is_empty())
						.or(contact.display_name)
						.unwrap_or_default(),
					status_message: contact.status_message.filter(|s| !s.is_empty()),
				});
			}
		}
		Ok(friends)
	}
}

/// linejs's `isApiNotCapable`.
fn not_capable(e: &Error) -> bool {
	e.to_string().to_ascii_lowercase().contains("api method not capable")
}
