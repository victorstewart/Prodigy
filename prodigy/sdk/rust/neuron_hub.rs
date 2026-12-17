// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::env;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;

pub const SDK_VERSION: &str = "1.0.0";
pub const WIRE_SERIES: &str = "WIRE_V2";
pub const WIRE_PROTOCOL_VERSION: u32 = 5;

const CONTAINER_PARAMETERS_MAGIC: &[u8; 8] = b"PRDPAR03";
const CREDENTIAL_BUNDLE_MAGIC: &[u8; 8] = b"PRDBUN01";
const CREDENTIAL_DELTA_MAGIC: &[u8; 8] = b"PRDDEL01";
const FRAME_HEADER_SIZE: usize = 8;

/// Decoder limits shared by every Prodigy SDK. A frame larger than
/// `MAX_MESSAGE_FRAME_BYTES` (the neuron's own control-frame ceiling) is
/// rejected before its body is buffered, and a collection count is rejected
/// before any allocation when it exceeds `MAX_WIRE_COLLECTION_ELEMENTS` or when
/// the remaining payload is too short to encode that many elements.
pub const MAX_MESSAGE_FRAME_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_WIRE_COLLECTION_ELEMENTS: usize = 16 * 1024;

// Smallest wire encoding of one element of each decoded collection.
const WIRE_STRING_MIN_BYTES: usize = 4; // u32 length
const WIRE_STRING_PAIR_MIN_BYTES: usize = 8; // two strings
const WIRE_IP_ADDRESS_MIN_BYTES: usize = 17; // 16 bytes + bool
const WIRE_TLS_IDENTITY_MIN_BYTES: usize = 52; // 4 strings, u64, 2 i64, 3 arrays
const WIRE_API_CREDENTIAL_MIN_BYTES: usize = 48; // 3 strings, u64, 3 i64, map
const WIRE_TLS_RESUMPTION_KEY_EPOCH_MIN_BYTES: usize = 73; // u64, u8, 16, 32, 2 i64
const WIRE_TLS_RESUMPTION_SNAPSHOT_MIN_BYTES: usize = 16; // u64, string, array
const WIRE_OWN_SERVICE_BYTES: usize = 7; // u8 role, u32, u16
const WIRE_PAIRING_TAIL_MIN_BYTES: usize = PAIRING_TAIL_FIXED_BYTES + 1; // a 1-byte peer name
const WIRE_FLAG_MIN_BYTES: usize = 8; // u64
const FRAME_ALIGNMENT: usize = 16;
// Bits 1-5 of `own_roles`; bits 0, 6 and 7 must be zero.
const OWN_ROLES_MASK: u8 = 0b0011_1110;

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct U128
{
   pub bytes: [u8; 16],
}

impl U128
{
   fn decode(reader: &mut Reader<'_>) -> io::Result<Self>
   {
      let mut bytes = [0u8; 16];
      bytes.copy_from_slice(reader.raw(16)?);
      Ok(Self { bytes })
   }

   fn encode(&self, writer: &mut Writer)
   {
      writer.raw(&self.bytes);
   }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IpAddress
{
   pub bytes: [u8; 16],
   pub is_ipv6: bool,
}

impl IpAddress
{
   fn decode(reader: &mut Reader<'_>) -> io::Result<Self>
   {
      let mut bytes = [0u8; 16];
      bytes.copy_from_slice(reader.raw(16)?);
      Ok(Self {
         bytes,
         is_ipv6: reader.boolean()?,
      })
   }

   fn encode(&self, writer: &mut Writer)
   {
      writer.raw(&self.bytes);
      writer.boolean(self.is_ipv6);
   }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IpPrefix
{
   pub address: IpAddress,
   pub cidr: u8,
}

impl IpPrefix
{
   fn decode(reader: &mut Reader<'_>) -> io::Result<Self>
   {
      Ok(Self {
         address: IpAddress::decode(reader)?,
         cidr: reader.u8()?,
      })
   }

   fn encode(&self, writer: &mut Writer)
   {
      self.address.encode(writer);
      writer.u8(self.cidr);
   }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TlsIdentity
{
   pub name: String,
   pub generation: u64,
   pub not_before_ms: i64,
   pub not_after_ms: i64,
   pub cert_pem: String,
   pub key_pem: String,
   pub chain_pem: String,
   pub dns_sans: Vec<String>,
   pub ip_sans: Vec<IpAddress>,
   pub tags: Vec<String>,
}

impl TlsIdentity
{
   fn decode_fields(reader: &mut Reader<'_>) -> io::Result<Self>
   {
      Ok(Self {
         name: reader.string()?,
         generation: reader.u64()?,
         not_before_ms: reader.i64()?,
         not_after_ms: reader.i64()?,
         cert_pem: reader.string()?,
         key_pem: reader.string()?,
         chain_pem: reader.string()?,
         dns_sans: decode_string_vec(reader)?,
         ip_sans: decode_vec(reader, WIRE_IP_ADDRESS_MIN_BYTES, IpAddress::decode)?,
         tags: decode_string_vec(reader)?,
      })
   }

   fn encode_fields(&self, writer: &mut Writer) -> io::Result<()>
   {
      writer.string(&self.name)?;
      writer.u64(self.generation);
      writer.i64(self.not_before_ms);
      writer.i64(self.not_after_ms);
      writer.string(&self.cert_pem)?;
      writer.string(&self.key_pem)?;
      writer.string(&self.chain_pem)?;
      encode_string_vec(writer, &self.dns_sans)?;
      encode_vec(writer, &self.ip_sans, |item, inner| {
         item.encode(inner);
         Ok(())
      })?;
      encode_string_vec(writer, &self.tags)?;
      Ok(())
   }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ApiCredential
{
   pub name: String,
   pub provider: String,
   pub generation: u64,
   pub expires_at_ms: i64,
   pub active_from_ms: i64,
   pub sunset_at_ms: i64,
   pub material: String,
   pub metadata: BTreeMap<String, String>,
}

impl ApiCredential
{
   fn decode_fields(reader: &mut Reader<'_>) -> io::Result<Self>
   {
      let name = reader.string()?;
      let provider = reader.string()?;
      let generation = reader.u64()?;
      let expires_at_ms = reader.i64()?;
      let active_from_ms = reader.i64()?;
      let sunset_at_ms = reader.i64()?;
      let material = reader.string()?;

      let metadata_count = reader.collection_count(WIRE_STRING_PAIR_MIN_BYTES)?;
      let mut metadata = BTreeMap::new();
      for _ in 0..metadata_count
      {
         metadata.insert(reader.string()?, reader.string()?);
      }

      Ok(Self {
         name,
         provider,
         generation,
         expires_at_ms,
         active_from_ms,
         sunset_at_ms,
         material,
         metadata,
      })
   }

   fn encode_fields(&self, writer: &mut Writer) -> io::Result<()>
   {
      writer.string(&self.name)?;
      writer.string(&self.provider)?;
      writer.u64(self.generation);
      writer.i64(self.expires_at_ms);
      writer.i64(self.active_from_ms);
      writer.i64(self.sunset_at_ms);
      writer.string(&self.material)?;
      writer.u32(checked_u32(self.metadata.len())?);
      for (key, value) in &self.metadata
      {
         writer.string(key)?;
         writer.string(value)?;
      }

      Ok(())
   }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CredentialBundle
{
   pub tls_identities: Vec<TlsIdentity>,
   pub api_credentials: Vec<ApiCredential>,
   pub tls_resumption_snapshots: Vec<TlsResumptionSnapshot>,
   pub bundle_generation: u64,
}

impl CredentialBundle
{
   pub fn decode(bytes: &[u8]) -> io::Result<Self>
   {
      let mut reader = Reader::new(bytes);
      reader.header(CREDENTIAL_BUNDLE_MAGIC)?;

      let tls_identities = decode_vec(&mut reader, WIRE_TLS_IDENTITY_MIN_BYTES, TlsIdentity::decode_fields)?;
      let api_credentials = decode_vec(&mut reader, WIRE_API_CREDENTIAL_MIN_BYTES, ApiCredential::decode_fields)?;
      let bundle_generation = reader.u64()?;
      let tls_resumption_snapshots =
         decode_vec(&mut reader, WIRE_TLS_RESUMPTION_SNAPSHOT_MIN_BYTES, TlsResumptionSnapshot::decode_fields)?;
      let bundle = Self {
         tls_identities,
         api_credentials,
         tls_resumption_snapshots,
         bundle_generation,
      };

      reader.finish()?;
      Ok(bundle)
   }

   pub fn encode(&self) -> io::Result<Vec<u8>>
   {
      let mut writer = Writer::new();
      writer.header(CREDENTIAL_BUNDLE_MAGIC);
      encode_vec(
         &mut writer,
         &self.tls_identities,
         TlsIdentity::encode_fields,
      )?;
      encode_vec(
         &mut writer,
         &self.api_credentials,
         ApiCredential::encode_fields,
      )?;
      writer.u64(self.bundle_generation);
      encode_vec(
         &mut writer,
         &self.tls_resumption_snapshots,
         TlsResumptionSnapshot::encode_fields,
      )?;
      Ok(writer.finish())
   }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CredentialDelta
{
   pub bundle_generation: u64,
   pub updated_tls: Vec<TlsIdentity>,
   pub removed_tls_names: Vec<String>,
   pub updated_api: Vec<ApiCredential>,
   pub removed_api_names: Vec<String>,
   pub updated_resumption_snapshots: Vec<TlsResumptionSnapshot>,
   pub removed_resumption_wormhole_names: Vec<String>,
   pub reason: String,
}

impl CredentialDelta
{
   pub fn decode(bytes: &[u8]) -> io::Result<Self>
   {
      let mut reader = Reader::new(bytes);
      reader.header(CREDENTIAL_DELTA_MAGIC)?;

      let delta = Self {
         bundle_generation: reader.u64()?,
         updated_tls: decode_vec(&mut reader, WIRE_TLS_IDENTITY_MIN_BYTES, TlsIdentity::decode_fields)?,
         removed_tls_names: decode_string_vec(&mut reader)?,
         updated_api: decode_vec(&mut reader, WIRE_API_CREDENTIAL_MIN_BYTES, ApiCredential::decode_fields)?,
         removed_api_names: decode_string_vec(&mut reader)?,
         reason: reader.string()?,
         updated_resumption_snapshots: decode_vec(
            &mut reader,
            WIRE_TLS_RESUMPTION_SNAPSHOT_MIN_BYTES,
            TlsResumptionSnapshot::decode_fields,
         )?,
         removed_resumption_wormhole_names: decode_string_vec(&mut reader)?,
      };

      reader.finish()?;
      Ok(delta)
   }

   pub fn encode(&self) -> io::Result<Vec<u8>>
   {
      let mut writer = Writer::new();
      writer.header(CREDENTIAL_DELTA_MAGIC);
      writer.u64(self.bundle_generation);
      encode_vec(&mut writer, &self.updated_tls, TlsIdentity::encode_fields)?;
      encode_string_vec(&mut writer, &self.removed_tls_names)?;
      encode_vec(&mut writer, &self.updated_api, ApiCredential::encode_fields)?;
      encode_string_vec(&mut writer, &self.removed_api_names)?;
      writer.string(&self.reason)?;
      encode_vec(
         &mut writer,
         &self.updated_resumption_snapshots,
         TlsResumptionSnapshot::encode_fields,
      )?;
      encode_string_vec(&mut writer, &self.removed_resumption_wormhole_names)?;
      Ok(writer.finish())
   }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TlsResumptionKeyEpoch
{
   pub generation: u64,
   pub role: u8,
   pub key_id: [u8; 16],
   pub master_secret: [u8; 32],
   pub issue_until_ms: i64,
   pub accept_until_ms: i64,
}

impl TlsResumptionKeyEpoch
{
   fn decode_fields(reader: &mut Reader<'_>) -> io::Result<Self>
   {
      let generation = reader.u64()?;
      let role = reader.u8()?;
      if role > 1
      {
         return Err(invalid_data("invalid tls resumption key role"));
      }
      let mut key_id = [0u8; 16];
      key_id.copy_from_slice(reader.raw(16)?);
      let mut master_secret = [0u8; 32];
      master_secret.copy_from_slice(reader.raw(32)?);
      Ok(Self {
         generation,
         role,
         key_id,
         master_secret,
         issue_until_ms: reader.i64()?,
         accept_until_ms: reader.i64()?,
      })
   }

   fn encode_fields(&self, writer: &mut Writer) -> io::Result<()>
   {
      if self.role > 1
      {
         return Err(invalid_data("invalid tls resumption key role"));
      }
      writer.u64(self.generation);
      writer.u8(self.role);
      writer.raw(&self.key_id);
      writer.raw(&self.master_secret);
      writer.i64(self.issue_until_ms);
      writer.i64(self.accept_until_ms);
      Ok(())
   }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TlsResumptionSnapshot
{
   pub generation: u64,
   pub wormhole_name: String,
   pub key_ring: Vec<TlsResumptionKeyEpoch>,
}

impl TlsResumptionSnapshot
{
   fn decode_fields(reader: &mut Reader<'_>) -> io::Result<Self>
   {
      let snapshot = Self {
         generation: reader.u64()?,
         wormhole_name: reader.string()?,
         key_ring: decode_vec(reader, WIRE_TLS_RESUMPTION_KEY_EPOCH_MIN_BYTES, TlsResumptionKeyEpoch::decode_fields)?,
      };
      Ok(snapshot)
   }

   fn encode_fields(&self, writer: &mut Writer) -> io::Result<()>
   {
      writer.u64(self.generation);
      writer.string(&self.wormhole_name)?;
      encode_vec(writer, &self.key_ring, TlsResumptionKeyEpoch::encode_fields)?;
      Ok(())
   }
}

/// The one role numbering every Prodigy application sees, mirrored from
/// `prodigy/sdk/cpp/prodigy_service_role.h`. A container learns each peer as
/// (application name, role, shard group) and never as a number.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ServiceRole
{
   #[default]
   Clients = 1,
   Siblings = 2,
   Cousins = 3,
   Seeding = 4,
   Sharding = 5,
}

impl ServiceRole
{
   /// The role for a wire value; zero and 6-255 are invalid.
   pub fn from_u8(value: u8) -> Option<Self>
   {
      match value
      {
         1 => Some(Self::Clients),
         2 => Some(Self::Siblings),
         3 => Some(Self::Cousins),
         4 => Some(Self::Seeding),
         5 => Some(Self::Sharding),
         _ => None,
      }
   }

   /// This role's bit in `ContainerParameters::own_roles`.
   pub fn bit(self) -> u8
   {
      1u8 << (self as u8)
   }

   fn decode(reader: &mut Reader<'_>) -> io::Result<Self>
   {
      Self::from_u8(reader.u8()?).ok_or_else(|| invalid_data("invalid service role"))
   }
}

/// A stateless application's service, or a peer that has no shard group.
pub const NO_SHARD_GROUP: u32 = 0xFFFF_FFFF;
pub const MAX_APPLICATION_NAME_BYTES: usize = 96;

/// Application names are 1-96 bytes of `[A-Za-z0-9_.-]` that do not start
/// with a digit.
pub fn application_name_valid(name: &[u8]) -> bool
{
   !name.is_empty()
      && name.len() <= MAX_APPLICATION_NAME_BYTES
      && !name[0].is_ascii_digit()
      && name
         .iter()
         .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_' || *byte == b'-' || *byte == b'.')
}

fn decode_application_name(reader: &mut Reader<'_>) -> io::Result<String>
{
   let length = reader.u8()? as usize;
   let name = reader.raw(length)?;
   if !application_name_valid(name)
   {
      return Err(invalid_data("invalid application name"));
   }
   Ok(String::from_utf8(name.to_vec()).expect("application names are ASCII"))
}

fn encode_application_name(writer: &mut Writer, name: &str) -> io::Result<()>
{
   if !application_name_valid(name.as_bytes())
   {
      return Err(invalid_data("invalid application name"));
   }
   writer.u8(name.len() as u8);
   writer.raw(name.as_bytes());
   Ok(())
}

/// One service this member advertises: its role, its shard group
/// (`NO_SHARD_GROUP` when stateless) and its port.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OwnService
{
   pub role: ServiceRole,
   pub shard_group: u32,
   pub port: u16,
}

pub const PAIRING_FRAME_VERSION: u8 = 1;
/// Fixed bytes of a pairing frame body; the peer name follows.
pub const PAIRING_FRAME_FIXED_BYTES: usize = 55;
/// Fixed bytes of a startup pairing (the body from `role` onward).
pub const PAIRING_TAIL_FIXED_BYTES: usize = PAIRING_FRAME_FIXED_BYTES - 2;

/// One pairing, delivered on topic 4 (advertisement) or 5 (subscription) and
/// in the startup arrays. In a subscriber's pairing the peer is the
/// advertiser: its application, the role it advertises, and its group. In an
/// advertiser's pairing the peer is the subscriber's application, and `role`
/// and `service_shard_group` say which of this member's own services it is
/// for; `peer_shard_group` is the subscriber's own group.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Pairing
{
   pub activate: bool,
   pub role: ServiceRole,
   /// The paired service's group, or `NO_SHARD_GROUP` for a stateless advertiser.
   pub service_shard_group: u32,
   /// The peer member's own group, or `NO_SHARD_GROUP` if the peer is stateless.
   pub peer_shard_group: u32,
   /// The advertiser's port.
   pub port: u16,
   pub secret: U128,
   /// The peer container's address.
   pub address: U128,
   /// Transitional and opaque: Prodigy removes it once no application reads
   /// it. Applications must not read it; only the Aegis pairing hash uses it.
   pub pairing_token: u64,
   pub peer_application_name: String,
}

/// Both directions share one record; the topic supplies the meaning.
pub type AdvertisementPairing = Pairing;
pub type SubscriptionPairing = Pairing;

impl Pairing
{
   /// Strict: version 1, activate 0 or 1, a role of 1-5, reserved 0, a valid
   /// peer name of 1-96 bytes, and no byte beyond the name.
   pub fn decode_payload(bytes: &[u8]) -> io::Result<Self>
   {
      let mut reader = Reader::new(bytes);
      if reader.u8()? != PAIRING_FRAME_VERSION
      {
         return Err(invalid_data("unsupported pairing version"));
      }
      let activate = reader.boolean()?;
      let mut pairing = Self::decode_tail(&mut reader)?;
      pairing.activate = activate;
      reader.finish()?;
      Ok(pairing)
   }

   pub fn encode_payload(&self) -> io::Result<Vec<u8>>
   {
      let mut writer = Writer::new();
      writer.u8(PAIRING_FRAME_VERSION);
      writer.boolean(self.activate);
      self.encode_tail(&mut writer)?;
      Ok(writer.finish())
   }

   /// Decodes the body from `role` onward, as the startup arrays carry it;
   /// `activate` is implied true.
   fn decode_tail(reader: &mut Reader<'_>) -> io::Result<Self>
   {
      let role = ServiceRole::decode(reader)?;
      if reader.u8()? != 0
      {
         return Err(invalid_data("pairing reserved byte must be zero"));
      }
      Ok(Self {
         activate: true,
         role,
         service_shard_group: reader.u32()?,
         peer_shard_group: reader.u32()?,
         port: reader.u16()?,
         secret: U128::decode(reader)?,
         address: U128::decode(reader)?,
         pairing_token: reader.u64()?,
         peer_application_name: decode_application_name(reader)?,
      })
   }

   fn encode_tail(&self, writer: &mut Writer) -> io::Result<()>
   {
      writer.u8(self.role as u8);
      writer.u8(0);
      writer.u32(self.service_shard_group);
      writer.u32(self.peer_shard_group);
      writer.u16(self.port);
      self.secret.encode(writer);
      self.address.encode(writer);
      writer.u64(self.pairing_token);
      encode_application_name(writer, &self.peer_application_name)
   }
}

/// One resize operation on `ContainerTopic::ResourceDelta`, both directions.
/// The Neuron sends `Request` with the target; the container answers with the
/// same delta ID and `Adopted` (what it now uses; it may answer more than once
/// as adoption progresses), `Rejected`, or `Deferred` (grant fine, adoption
/// pending).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ResourceDeltaPhase
{
   #[default]
   Request = 0,
   Adopted = 1,
   Rejected = 2,
   Deferred = 3,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ResourceDeltaCpuMode
{
   #[default]
   Dedicated = 0,
   Shared = 1,
}

/// Why a store rejected or deferred: unspecified; `RelaunchRequired` (only a
/// relaunch at the new size can do this); `BelowAllocated` (the target is
/// below what the store has allocated).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ResourceDeltaReasonCode
{
   #[default]
   Unspecified = 0,
   RelaunchRequired = 1,
   BelowAllocated = 2,
}

pub const RESOURCE_DELTA_VERSION: u8 = 2;
pub const RESOURCE_DELTA_MAX_REASON_BYTES: usize = 256;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ResourceDelta
{
   pub phase: ResourceDeltaPhase,
   pub delta_id: u64,
   pub cpu_mode: ResourceDeltaCpuMode,
   /// Dedicated: whole cores. Shared: the core hint only; `cpu_millis` is the grant.
   pub logical_cores: u16,
   pub cpu_millis: u32,
   pub memory_mb: u32,
   pub storage_mb: u32,
   /// Dedicated: the inclusive CPU range of the grant. Shared: 0, 0.
   pub low_cpu: u16,
   pub high_cpu: u16,
   pub is_downscale: bool,
   pub grace_seconds: u32,
   /// Rejected and deferred only; `Unspecified` otherwise.
   pub reason_code: ResourceDeltaReasonCode,
   pub reason: String,
}

impl ResourceDelta
{
   fn reasoned(&self) -> bool
   {
      matches!(self.phase, ResourceDeltaPhase::Rejected | ResourceDeltaPhase::Deferred)
   }

   fn cpu_range_valid(&self) -> bool
   {
      match self.cpu_mode
      {
         ResourceDeltaCpuMode::Shared => self.low_cpu == 0 && self.high_cpu == 0,
         ResourceDeltaCpuMode::Dedicated => self.low_cpu <= self.high_cpu,
      }
   }

   pub fn encode_payload(&self) -> io::Result<Vec<u8>>
   {
      if self.delta_id == 0
         || self.reason.len() > RESOURCE_DELTA_MAX_REASON_BYTES
         || (!self.reasoned() && (!self.reason.is_empty() || self.reason_code != ResourceDeltaReasonCode::Unspecified))
         || !self.cpu_range_valid()
      {
         return Err(invalid_data("invalid resource delta"));
      }

      let mut writer = Writer::new();
      writer.u8(RESOURCE_DELTA_VERSION);
      writer.u8(self.phase as u8);
      writer.u64(self.delta_id);
      writer.u8(self.cpu_mode as u8);
      writer.u16(self.logical_cores);
      writer.u32(self.cpu_millis);
      writer.u32(self.memory_mb);
      writer.u32(self.storage_mb);
      writer.u16(self.low_cpu);
      writer.u16(self.high_cpu);
      writer.boolean(self.is_downscale);
      writer.u32(self.grace_seconds);
      writer.u8(self.reason_code as u8);
      writer.u16(self.reason.len() as u16);
      writer.raw(self.reason.as_bytes());
      Ok(writer.finish())
   }

   pub fn decode_payload(bytes: &[u8]) -> io::Result<Self>
   {
      let mut reader = Reader::new(bytes);
      if reader.u8()? != RESOURCE_DELTA_VERSION
      {
         return Err(invalid_data("unsupported resource delta version"));
      }

      let phase = match reader.u8()?
      {
         0 => ResourceDeltaPhase::Request,
         1 => ResourceDeltaPhase::Adopted,
         2 => ResourceDeltaPhase::Rejected,
         3 => ResourceDeltaPhase::Deferred,
         value => return Err(invalid_data(format!("invalid resource delta phase {value}"))),
      };
      let delta_id = reader.u64()?;
      if delta_id == 0
      {
         return Err(invalid_data("resource delta id is zero"));
      }
      let cpu_mode = match reader.u8()?
      {
         0 => ResourceDeltaCpuMode::Dedicated,
         1 => ResourceDeltaCpuMode::Shared,
         value => return Err(invalid_data(format!("invalid resource delta cpu mode {value}"))),
      };
      let logical_cores = reader.u16()?;
      let cpu_millis = reader.u32()?;
      let memory_mb = reader.u32()?;
      let storage_mb = reader.u32()?;
      let low_cpu = reader.u16()?;
      let high_cpu = reader.u16()?;
      let is_downscale = reader.boolean()?;
      let grace_seconds = reader.u32()?;
      let reason_code = match reader.u8()?
      {
         0 => ResourceDeltaReasonCode::Unspecified,
         1 => ResourceDeltaReasonCode::RelaunchRequired,
         2 => ResourceDeltaReasonCode::BelowAllocated,
         value => return Err(invalid_data(format!("invalid resource delta reason code {value}"))),
      };
      let reason_bytes = reader.u16()? as usize;
      if reason_bytes > RESOURCE_DELTA_MAX_REASON_BYTES
      {
         return Err(invalid_data("resource delta reason too long"));
      }
      let reason = String::from_utf8(reader.raw(reason_bytes)?.to_vec())
         .map_err(|_| invalid_data("invalid utf-8 resource delta reason"))?;
      reader.finish()?;

      let delta = Self {
         phase,
         delta_id,
         cpu_mode,
         logical_cores,
         cpu_millis,
         memory_mb,
         storage_mb,
         low_cpu,
         high_cpu,
         is_downscale,
         grace_seconds,
         reason_code,
         reason,
      };
      if (!delta.reasoned() && (reason_bytes > 0 || reason_code != ResourceDeltaReasonCode::Unspecified))
         || !delta.cpu_range_valid()
      {
         return Err(invalid_data("invalid resource delta"));
      }

      Ok(delta)
   }
}

/// Payload of every ready frame (`ContainerTopic::Healthy`): whether this
/// container answers resizes and, when it does, how long the Neuron waits for
/// an answer that is not deferred.
pub const RESIZE_ADOPTION_DECLARATION_VERSION: u8 = 1;
pub const RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS: u16 = 30;
pub const RESIZE_ADOPTION_MAX_TIMEOUT_SECONDS: u16 = 600;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResizeAdoptionDeclaration
{
   pub acknowledges_resize: bool,
   pub adoption_timeout_seconds: u16,
}

impl Default for ResizeAdoptionDeclaration
{
   fn default() -> Self
   {
      Self {
         acknowledges_resize: false,
         adoption_timeout_seconds: RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS,
      }
   }
}

fn resize_adoption_timeout_valid(timeout_seconds: u16) -> bool
{
   timeout_seconds >= 1 && timeout_seconds <= RESIZE_ADOPTION_MAX_TIMEOUT_SECONDS
}

impl ResizeAdoptionDeclaration
{
   pub fn encode_payload(&self) -> io::Result<Vec<u8>>
   {
      if self.acknowledges_resize && !resize_adoption_timeout_valid(self.adoption_timeout_seconds)
      {
         return Err(invalid_data("resize adoption timeout must be 1..600 seconds"));
      }

      let mut writer = Writer::new();
      writer.u8(RESIZE_ADOPTION_DECLARATION_VERSION);
      writer.boolean(self.acknowledges_resize);
      writer.u16(if self.acknowledges_resize { self.adoption_timeout_seconds } else { RESIZE_ADOPTION_DEFAULT_TIMEOUT_SECONDS });
      Ok(writer.finish())
   }

   pub fn decode_payload(bytes: &[u8]) -> io::Result<Self>
   {
      let mut reader = Reader::new(bytes);
      if reader.u8()? != RESIZE_ADOPTION_DECLARATION_VERSION
      {
         return Err(invalid_data("unsupported resize adoption declaration version"));
      }

      let acknowledges_resize = reader.boolean()?;
      let timeout_seconds = reader.u16()?;
      reader.finish()?;
      if !acknowledges_resize
      {
         return Ok(Self::default());
      }
      if !resize_adoption_timeout_valid(timeout_seconds)
      {
         return Err(invalid_data("resize adoption timeout out of range"));
      }

      Ok(Self {
         acknowledges_resize,
         adoption_timeout_seconds: timeout_seconds,
      })
   }
}

/// Another member of this container's stateful application is permanently
/// retired: its identity never returns. Restarts, in-place updates and
/// transient disconnects never produce one. A non-zero replacement names the
/// member that took its place; that member's pairings were delivered first.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StatefulMemberRetirement
{
   pub sequence: u64,
   pub container_uuid: U128,
   pub address: U128,
   pub shard_group: u32,
   pub replacement_container_uuid: U128,
   pub replacement_address: U128,
}

const STATEFUL_MEMBER_RETIREMENT_VERSION: u8 = 2;
const STATEFUL_MEMBER_RETIREMENT_ACK_VERSION: u8 = 1;
const STATEFUL_MEMBER_RETIREMENT_NOTICE_BYTES: usize = 1 + 8 + 16 + 16 + 4 + 16 + 16;
const STATEFUL_MEMBER_RETIREMENT_ACK_BYTES: usize = 1 + 8 + 16;

/// Decodes a stateful member retirement notice, exactly 77 bytes: version(1)
/// = 2, sequence(8) containerUUID(16) address(16) shardGroup(4)
/// replacementContainerUUID(16) replacementAddress(16).
pub fn decode_stateful_member_retirement_payload(bytes: &[u8]) -> io::Result<StatefulMemberRetirement>
{
   if bytes.len() != STATEFUL_MEMBER_RETIREMENT_NOTICE_BYTES
   {
      return Err(invalid_data("stateful member retirement has invalid length"));
   }

   let mut reader = Reader::new(bytes);
   if reader.u8()? != STATEFUL_MEMBER_RETIREMENT_VERSION
   {
      return Err(invalid_data("unsupported stateful member retirement version"));
   }

   let retirement = StatefulMemberRetirement {
      sequence: reader.u64()?,
      container_uuid: U128::decode(&mut reader)?,
      address: U128::decode(&mut reader)?,
      shard_group: reader.u32()?,
      replacement_container_uuid: U128::decode(&mut reader)?,
      replacement_address: U128::decode(&mut reader)?,
   };
   reader.finish()?;

   let zero = U128::default();
   if retirement.sequence == 0
      || retirement.sequence == u64::MAX
      || retirement.container_uuid == zero
      || retirement.replacement_container_uuid == retirement.container_uuid
      || (retirement.replacement_container_uuid == zero && retirement.replacement_address != zero)
   {
      return Err(invalid_data("invalid stateful member retirement"));
   }

   Ok(retirement)
}

/// Builds the acknowledgement payload: version(1) = 1, sequence(8)
/// retiredContainerUUID(16).
pub fn build_stateful_member_retired_ack_payload(
   retirement: &StatefulMemberRetirement,
) -> io::Result<Vec<u8>>
{
   if retirement.sequence == 0
      || retirement.sequence == u64::MAX
      || retirement.container_uuid == U128::default()
   {
      return Err(io::Error::new(
         io::ErrorKind::InvalidInput,
         "invalid stateful member retirement acknowledgement",
      ));
   }

   let mut payload = Vec::with_capacity(STATEFUL_MEMBER_RETIREMENT_ACK_BYTES);
   payload.push(STATEFUL_MEMBER_RETIREMENT_ACK_VERSION);
   payload.extend_from_slice(&retirement.sequence.to_le_bytes());
   payload.extend_from_slice(&retirement.container_uuid.bytes);
   Ok(payload)
}

pub fn build_stateful_member_retired_ack_frame(
   retirement: &StatefulMemberRetirement,
) -> io::Result<Vec<u8>>
{
   build_message_frame(
      ContainerTopic::StatefulMemberRetired,
      &build_stateful_member_retired_ack_payload(retirement)?,
   )
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MetricPair
{
   pub key: u64,
   pub value: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContainerParameters
{
   pub uuid: U128,
   pub memory_mb: u32,
   pub storage_mb: u32,
   pub logical_cores: u16,
   /// Inherited cgroup FDs supplied by the runtime before the neuron FD.
   /// Keep this in the compact startup projection's wire order.
   pub isolated_child_cgroups: Vec<i32>,
   /// The background child's inherited cgroup FD, or -1 when there is none.
   pub background_child_cgroup: i32,
   pub neuron_fd: i32,
   pub low_cpu: i32,
   pub high_cpu: i32,
   /// This container's own application name.
   pub application_name: String,
   /// Bit r is set when this member holds role r (see `ServiceRole::bit`).
   /// The sharding bit means the plan is sharded.
   pub own_roles: u8,
   /// This member's shard group, or `NO_SHARD_GROUP` when stateless.
   pub shard_group: u32,
   /// The plan's shard group count, or 0 when stateless.
   pub shard_groups: u32,
   /// What this member advertises.
   pub own_services: Vec<OwnService>,
   /// Startup pairings; `activate` is implied true.
   pub subscription_pairings: Vec<SubscriptionPairing>,
   pub advertisement_pairings: Vec<AdvertisementPairing>,
   pub private6: IpPrefix,
   pub just_crashed: bool,
   pub datacenter_unique_tag: u8,
   pub flags: Vec<u64>,
   pub credential_bundle: Option<CredentialBundle>,
   /// This container's own deployment, an opaque identity.
   pub deployment_id: u64,
   pub task_attempt_number: u32,
}

// Absent background child is -1, not 0: a zero FD would be refused.
impl Default for ContainerParameters
{
   fn default() -> Self
   {
      Self {
         uuid: Default::default(),
         memory_mb: Default::default(),
         storage_mb: Default::default(),
         logical_cores: Default::default(),
         isolated_child_cgroups: Default::default(),
         background_child_cgroup: -1,
         neuron_fd: Default::default(),
         low_cpu: Default::default(),
         high_cpu: Default::default(),
         application_name: Default::default(),
         own_roles: Default::default(),
         shard_group: Default::default(),
         shard_groups: Default::default(),
         own_services: Default::default(),
         subscription_pairings: Default::default(),
         advertisement_pairings: Default::default(),
         private6: Default::default(),
         just_crashed: Default::default(),
         datacenter_unique_tag: Default::default(),
         flags: Default::default(),
         credential_bundle: Default::default(),
         deployment_id: Default::default(),
         task_attempt_number: Default::default(),
      }
   }
}

impl ContainerParameters
{
   /// Accepts only compact `PRDPAR03` startup parameters.
   pub fn decode(bytes: &[u8]) -> io::Result<Self>
   {
      let mut reader = Reader::new(bytes);
      reader.header(CONTAINER_PARAMETERS_MAGIC)?;

      let uuid = U128::decode(&mut reader)?;
      let memory_mb = reader.u32()?;
      let storage_mb = reader.u32()?;
      let logical_cores = reader.u16()?;
      let count = reader.u8()? as usize;
      if count > 64 { return Err(invalid_data("too many isolated child cgroups")); }
      let mut isolated_child_cgroups = Vec::with_capacity(count);
      for _ in 0..count {
         let fd = reader.i32()?;
         if fd < 3 { return Err(invalid_data("invalid isolated child cgroup fd")); }
         isolated_child_cgroups.push(fd);
      }
      let background_child_cgroup = reader.i32()?;
      if background_child_cgroup != -1 && background_child_cgroup < 3 { return Err(invalid_data("invalid background child cgroup fd")); }
      let neuron_fd = reader.i32()?;
      let low_cpu = reader.i32()?;
      let high_cpu = reader.i32()?;

      let application_name = decode_application_name(&mut reader)?;
      let own_roles = reader.u8()?;
      if own_roles & !OWN_ROLES_MASK != 0
      {
         return Err(invalid_data("invalid own roles"));
      }
      let shard_group = reader.u32()?;
      let shard_groups = reader.u32()?;

      let own_services = decode_vec(&mut reader, WIRE_OWN_SERVICE_BYTES, |inner| {
         Ok(OwnService {
            role: ServiceRole::decode(inner)?,
            shard_group: inner.u32()?,
            port: inner.u16()?,
         })
      })?;
      let subscription_pairings = decode_vec(&mut reader, WIRE_PAIRING_TAIL_MIN_BYTES, Pairing::decode_tail)?;
      let advertisement_pairings = decode_vec(&mut reader, WIRE_PAIRING_TAIL_MIN_BYTES, Pairing::decode_tail)?;

      let private6 = IpPrefix::decode(&mut reader)?;
      let just_crashed = reader.boolean()?;
      let datacenter_unique_tag = reader.u8()?;
      let flags = decode_vec(&mut reader, WIRE_FLAG_MIN_BYTES, |inner| inner.u64())?;
      let has_credential_bundle = reader.boolean()?;
      let credential_bundle = if has_credential_bundle {
         let tls_identities = decode_vec(&mut reader, WIRE_TLS_IDENTITY_MIN_BYTES, TlsIdentity::decode_fields)?;
         let api_credentials = decode_vec(&mut reader, WIRE_API_CREDENTIAL_MIN_BYTES, ApiCredential::decode_fields)?;
         let bundle_generation = reader.u64()?;
         let tls_resumption_snapshots =
            decode_vec(&mut reader, WIRE_TLS_RESUMPTION_SNAPSHOT_MIN_BYTES, TlsResumptionSnapshot::decode_fields)?;
         Some(CredentialBundle {
            tls_identities,
            api_credentials,
            tls_resumption_snapshots,
            bundle_generation,
         })
      }
      else
      {
         None
      };

      let deployment_id = reader.u64()?;
      let task_attempt_number = reader.u32()?;

      reader.finish()?;
      Ok(Self {
         uuid,
         memory_mb,
         storage_mb,
         logical_cores,
         isolated_child_cgroups,
         background_child_cgroup,
         neuron_fd,
         low_cpu,
         high_cpu,
         application_name,
         own_roles,
         shard_group,
         shard_groups,
         own_services,
         subscription_pairings,
         advertisement_pairings,
         private6,
         just_crashed,
         datacenter_unique_tag,
         flags,
         credential_bundle,
         deployment_id,
         task_attempt_number,
      })
   }

   pub fn encode(&self) -> io::Result<Vec<u8>>
   {
      let mut writer = Writer::new();
      writer.header(CONTAINER_PARAMETERS_MAGIC);
      self.uuid.encode(&mut writer);
      writer.u32(self.memory_mb);
      writer.u32(self.storage_mb);
      writer.u16(self.logical_cores);
      if self.isolated_child_cgroups.len() > 64 { return Err(invalid_data("too many isolated child cgroups")); }
      writer.u8(self.isolated_child_cgroups.len() as u8);
      for fd in &self.isolated_child_cgroups {
         if *fd < 3 { return Err(invalid_data("invalid isolated child cgroup fd")); }
         writer.i32(*fd);
      }
      if self.background_child_cgroup != -1 && self.background_child_cgroup < 3 { return Err(invalid_data("invalid background child cgroup fd")); }
      writer.i32(self.background_child_cgroup);
      writer.i32(self.neuron_fd);
      writer.i32(self.low_cpu);
      writer.i32(self.high_cpu);

      encode_application_name(&mut writer, &self.application_name)?;
      if self.own_roles & !OWN_ROLES_MASK != 0
      {
         return Err(invalid_data("invalid own roles"));
      }
      writer.u8(self.own_roles);
      writer.u32(self.shard_group);
      writer.u32(self.shard_groups);

      encode_vec(&mut writer, &self.own_services, |item, inner| {
         inner.u8(item.role as u8);
         inner.u32(item.shard_group);
         inner.u16(item.port);
         Ok(())
      })?;
      encode_vec(&mut writer, &self.subscription_pairings, Pairing::encode_tail)?;
      encode_vec(&mut writer, &self.advertisement_pairings, Pairing::encode_tail)?;

      self.private6.encode(&mut writer);
      writer.boolean(self.just_crashed);
      writer.u8(self.datacenter_unique_tag);
      encode_vec(&mut writer, &self.flags, |item, inner| {
         inner.u64(*item);
         Ok(())
      })?;

      writer.boolean(self.credential_bundle.is_some());
      if let Some(bundle) = &self.credential_bundle
      {
         encode_vec(
            &mut writer,
            &bundle.tls_identities,
            TlsIdentity::encode_fields,
         )?;
         encode_vec(
            &mut writer,
            &bundle.api_credentials,
            ApiCredential::encode_fields,
         )?;
         writer.u64(bundle.bundle_generation);
         encode_vec(
            &mut writer,
            &bundle.tls_resumption_snapshots,
            TlsResumptionSnapshot::encode_fields,
         )?;
      }

      writer.u64(self.deployment_id);
      writer.u32(self.task_attempt_number);

      Ok(writer.finish())
   }

   /// True when this member holds `role`.
   pub fn holds_role(&self, role: ServiceRole) -> bool
   {
      self.own_roles & role.bit() != 0
   }

   pub fn from_process() -> io::Result<Self>
   {
      if let Ok(fd_text) = env::var("PRODIGY_PARAMS_FD")
      {
         let fd = fd_text
            .parse::<RawFd>()
            .map_err(|_| invalid_data("invalid PRODIGY_PARAMS_FD"))?;
         let bytes = read_all_from_fd(fd)?;
         return Self::decode(&bytes);
      }

      if let Some(arg) = env::args_os().nth(1)
      {
         return Self::decode(arg.as_bytes());
      }

      Err(invalid_data("missing Prodigy startup parameters"))
   }
}

#[repr(u16)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContainerTopic
{
   None = 0,
   Ping = 1,
   Pong = 2,
   Stop = 3,
   AdvertisementPairing = 4,
   SubscriptionPairing = 5,
   Healthy = 6,
   Message = 7,
   ResourceDelta = 8,
   DatacenterUniqueTag = 9,
   Statistics = 10,
   // 11 carried the retired resource delta ack; never reused, and from_u16
   // rejects it as unknown.
   CredentialsRefresh = 12,
   WormholesRefresh = 13,
   RuntimeReady = 14,
   TaskResult = 15,
   // 16-21, 24 and 25 carried retired multi-cluster topics (cousin sessions,
   // cousin carrier frames, cross-cluster stateful data authority,
   // single-writer mesh receipts, three-site qualification).  They are never
   // reused; from_u16 rejects them as unknown.
   StatefulStoreReceipt = 22,
   StatefulStoreSeedAuthority = 23,
   StatefulStoreSourceBaseline = 26,
   StatefulStoreSourceCut = 27,
   StatefulStoreProofRecovery = 28,
   // 29-36 are not SDK topics (30-36 are Prodigy-internal); from_u16 rejects
   // them as unknown.
   StatefulMemberRetired = 37,
   // Neuron -> container only: this member's status for one of its
   // single-holder advertisements.
   SingleHolder = 38,
   // Neuron -> container only: the member's shard group and the deployment's
   // current shard-group count, sent when the count grows. No reply; the SDK
   // accepts it and ignores the body.
   StatefulShardGroups = 39,
   // 40 is container -> Neuron recovery progress, which no SDK sends yet.
   // One encoded conditional handoff, relayed to a member of a group with
   // conditional routing. The SDK accepts it and ignores the body.
   ConditionalHandoff = 41,
}

impl ContainerTopic
{
   fn from_u16(value: u16) -> io::Result<Self>
   {
      match value
      {
         0 => Ok(Self::None),
         1 => Ok(Self::Ping),
         2 => Ok(Self::Pong),
         3 => Ok(Self::Stop),
         4 => Ok(Self::AdvertisementPairing),
         5 => Ok(Self::SubscriptionPairing),
         6 => Ok(Self::Healthy),
         7 => Ok(Self::Message),
         8 => Ok(Self::ResourceDelta),
         9 => Ok(Self::DatacenterUniqueTag),
         10 => Ok(Self::Statistics),
         12 => Ok(Self::CredentialsRefresh),
         13 => Ok(Self::WormholesRefresh),
         14 => Ok(Self::RuntimeReady),
         15 => Ok(Self::TaskResult),
         22 => Ok(Self::StatefulStoreReceipt),
         23 => Ok(Self::StatefulStoreSeedAuthority),
         27 => Ok(Self::StatefulStoreSourceCut),
         28 => Ok(Self::StatefulStoreProofRecovery),
         37 => Ok(Self::StatefulMemberRetired),
         38 => Ok(Self::SingleHolder),
         39 => Ok(Self::StatefulShardGroups),
         41 => Ok(Self::ConditionalHandoff),
         _ => Err(invalid_data(format!("unknown container topic {value}"))),
      }
   }
}

/// The single-holder notice body: exactly 16 bytes, little-endian, packed:
/// version u8 (2), role u8 (1-5), is_holder u8 (0/1), reserved u8 (0),
/// shard_group u32, generation u64 (never 0).
pub const SINGLE_HOLDER_NOTICE_VERSION: u8 = 2;
pub const SINGLE_HOLDER_NOTICE_BYTES: usize = 16;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SingleHolderNotice
{
   pub role: ServiceRole,
   pub shard_group: u32,
   pub generation: u64,
   pub is_holder: bool,
}

impl SingleHolderNotice
{
   /// Strict: exactly 16 bytes, version 2, a role of 1-5, is_holder 0 or 1,
   /// reserved 0 and a nonzero generation.
   pub fn decode_payload(payload: &[u8]) -> io::Result<Self>
   {
      if payload.len() != SINGLE_HOLDER_NOTICE_BYTES
      {
         return Err(invalid_data("single holder notice must be exactly 16 bytes"));
      }
      if payload[0] != SINGLE_HOLDER_NOTICE_VERSION
      {
         return Err(invalid_data("unsupported single holder notice version"));
      }
      let role = ServiceRole::from_u8(payload[1]).ok_or_else(|| invalid_data("invalid single holder role"))?;
      if payload[2] > 1
      {
         return Err(invalid_data("invalid single holder flag"));
      }
      if payload[3] != 0
      {
         return Err(invalid_data("single holder reserved byte must be zero"));
      }
      let shard_group = u32::from_le_bytes(payload[4..8].try_into().expect("4 bytes"));
      let generation = u64::from_le_bytes(payload[8..16].try_into().expect("8 bytes"));
      if generation == 0
      {
         return Err(invalid_data("single holder notice needs a nonzero generation"));
      }
      Ok(Self {
         role,
         shard_group,
         generation,
         is_holder: payload[2] == 1,
      })
   }

   pub fn encode_payload(&self) -> [u8; SINGLE_HOLDER_NOTICE_BYTES]
   {
      let mut payload = [0u8; SINGLE_HOLDER_NOTICE_BYTES];
      payload[0] = SINGLE_HOLDER_NOTICE_VERSION;
      payload[1] = self.role as u8;
      payload[2] = u8::from(self.is_holder);
      payload[4..8].copy_from_slice(&self.shard_group.to_le_bytes());
      payload[8..16].copy_from_slice(&self.generation.to_le_bytes());
      payload
   }
}

/// This member's latest status for one single-holder advertisement.  Before
/// the first notice it is unknown, generation 0 and not the holder.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SingleHolderState
{
   pub known: bool,
   pub generation: u64,
   pub is_holder: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MessageFrame
{
   pub topic: ContainerTopic,
   pub payload: Vec<u8>,
}

#[derive(Default)]
pub struct FrameDecoder
{
   buffer: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultDispatch;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ControlPolicy
{
   pub credentials_refresh_ack: bool,
}

pub trait Dispatch: Sized
{
   fn begin_shutdown(&mut self, hub: &mut NeuronHub<Self>);

   fn end_of_dynamic_args(&mut self, _hub: &mut NeuronHub<Self>) {}

   fn advertisement_pairing(
      &mut self,
      _hub: &mut NeuronHub<Self>,
      _pairing: AdvertisementPairing,
   )
   {
   }

   fn subscription_pairing(&mut self, _hub: &mut NeuronHub<Self>, _pairing: SubscriptionPairing) {}

   /// A resize request. A hub that called `declare_resize_adoption` answers
   /// it, now or later, with `adopt_resource_delta`, `reject_resource_delta`
   /// or `defer_resource_delta` and the request's delta ID; otherwise the
   /// Neuron's own step has completed it and the hub's parameters already
   /// show the target.
   fn resource_delta(&mut self, _hub: &mut NeuronHub<Self>, _delta: ResourceDelta) {}

   fn credentials_refresh(&mut self, _hub: &mut NeuronHub<Self>, _delta: CredentialDelta) {}

   fn wormholes_refresh(&mut self, _hub: &mut NeuronHub<Self>, _payload: &[u8]) {}

   fn message_from_prodigy(&mut self, _hub: &mut NeuronHub<Self>, _payload: &[u8]) {}

   /// Another member of this container's stateful application is permanently
   /// retired; its identity never returns. Restarts, in-place updates and
   /// transient disconnects never produce one. A non-zero replacement names
   /// the member that took its place; its pairings were delivered first.
   /// Return true once durably applied to auto-acknowledge; return false to
   /// acknowledge later with `NeuronHub::queue_stateful_member_retired_ack`
   /// or `NeuronHub::acknowledge_stateful_member_retired`. Until acknowledged
   /// Prodigy redelivers to each new process incarnation, so apply
   /// idempotently.
   fn stateful_member_retired(
      &mut self,
      _hub: &mut NeuronHub<Self>,
      _retirement: StatefulMemberRetirement,
   ) -> bool
   {
      false
   }

   /// This member's status for its single-holder service `(role,
   /// shard_group)`.  Prodigy pairs subscribers of other applications only
   /// with the holder; the generation grows on every holder change.
   fn single_holder(
      &mut self,
      _hub: &mut NeuronHub<Self>,
      _role: ServiceRole,
      _shard_group: u32,
      _generation: u64,
      _is_holder: bool,
   )
   {
   }
}

impl Dispatch for DefaultDispatch
{
   fn begin_shutdown(&mut self, _hub: &mut NeuronHub<Self>) {}
}

pub struct NeuronHub<D: Dispatch>
{
   stream: Option<File>,
   dispatch: Option<D>,
   control_policy: ControlPolicy,
   queued_outbound: Vec<MessageFrame>,
   shutdown_requested: bool,
   // The latest single-holder notice per advertised (role, shard group).
   single_holder_states: BTreeMap<(ServiceRole, u32), SingleHolderState>,
   // Set by declare_resize_adoption; None declares that this container does
   // not answer resizes.
   resize_adoption_timeout_seconds: Option<u16>,
   // The pending request and this container's latest answer to it. The
   // answer is re-sent after every ready frame and on a repeated request, so
   // an adoption finished while disconnected is still heard.
   pending_resource_delta: Option<ResourceDelta>,
   pending_resource_delta_reply: Option<Vec<u8>>,
   pub parameters: ContainerParameters,
}

impl<D: Dispatch> NeuronHub<D> {
   pub fn new(parameters: ContainerParameters, dispatch: D) -> io::Result<Self>
   {
      if parameters.neuron_fd < 0
      {
         return Err(invalid_data("invalid neuron fd"));
      }

      let stream = unsafe { File::from_raw_fd(parameters.neuron_fd) };
      Ok(Self {
         stream: Some(stream),
         dispatch: Some(dispatch),
         control_policy: ControlPolicy::default(),
         queued_outbound: Vec::new(),
         shutdown_requested: false,
         single_holder_states: BTreeMap::new(),
         resize_adoption_timeout_seconds: None,
         pending_resource_delta: None,
         pending_resource_delta_reply: None,
         parameters,
      })
   }

   pub fn new_without_transport(parameters: ContainerParameters, dispatch: D) -> io::Result<Self>
   {
      Self::new_borrowed_transport(parameters, dispatch)
   }

   pub fn new_borrowed_transport(
      parameters: ContainerParameters,
      dispatch: D,
   ) -> io::Result<Self>
   {
      Ok(Self {
         stream: None,
         dispatch: Some(dispatch),
         control_policy: ControlPolicy::default(),
         queued_outbound: Vec::new(),
         shutdown_requested: false,
         single_holder_states: BTreeMap::new(),
         resize_adoption_timeout_seconds: None,
         pending_resource_delta: None,
         pending_resource_delta_reply: None,
         parameters,
      })
   }

   pub fn from_process(dispatch: D) -> io::Result<Self>
   {
      Self::new(ContainerParameters::from_process()?, dispatch)
   }

   pub fn from_process_without_transport(dispatch: D) -> io::Result<Self>
   {
      Self::from_process_borrowed_transport(dispatch)
   }

   pub fn from_process_borrowed_transport(dispatch: D) -> io::Result<Self>
   {
      Self::new_borrowed_transport(ContainerParameters::from_process()?, dispatch)
   }

   pub fn raw_fd(&self) -> RawFd
   {
      self.stream
         .as_ref()
         .map(|stream| stream.as_raw_fd())
         .unwrap_or(self.parameters.neuron_fd)
   }

   pub fn run_once(&mut self) -> io::Result<bool>
   {
      let stream = self
         .stream
         .as_mut()
         .ok_or_else(|| invalid_data("hub has no owned transport"))?;
      let Some(frame) = read_frame(stream)? else {
         return Ok(false);
      };

      for outbound in self.handle_message_frame(&frame)?
      {
         self.send_message_frame(&outbound)?;
      }
      Ok(true)
   }

   pub fn run_forever(&mut self) -> io::Result<()>
   {
      while self.run_once()? {}

      Ok(())
   }

   pub fn handle_decoded_frame(&mut self, frame: &MessageFrame) -> io::Result<Vec<Vec<u8>>>
   {
      let mut outbound = Vec::new();
      for frame in self.handle_message_frame(frame)?
      {
         outbound.push(build_message_frame(frame.topic, &frame.payload)?);
      }

      Ok(outbound)
   }

   pub fn handle_bytes(
      &mut self,
      decoder: &mut FrameDecoder,
      bytes: &[u8],
   ) -> io::Result<Vec<Vec<u8>>>
   {
      let mut outbound = Vec::new();
      for frame in decoder.feed(bytes)?
      {
         outbound.extend(self.handle_decoded_frame(&frame)?);
      }

      Ok(outbound)
   }

   /// Sends the ready frame, then the latest answer to the pending resize.
   pub fn signal_ready(&mut self) -> io::Result<()>
   {
      for frame in self.ready_frames()?
      {
         self.send_message_frame(&frame)?;
      }
      Ok(())
   }

   /// Declare that this container answers resizes. Call before signalling
   /// ready; the timeout (1..600 s) bounds how long the Neuron waits for an
   /// answer that is not deferred.
   pub fn declare_resize_adoption(&mut self, timeout_seconds: u16) -> io::Result<()>
   {
      if !resize_adoption_timeout_valid(timeout_seconds)
      {
         return Err(invalid_data("resize adoption timeout must be 1..600 seconds"));
      }
      self.resize_adoption_timeout_seconds = Some(timeout_seconds);
      Ok(())
   }

   pub fn with_resize_adoption(mut self, timeout_seconds: u16) -> io::Result<Self>
   {
      self.declare_resize_adoption(timeout_seconds)?;
      Ok(self)
   }

   pub fn resize_adoption_declaration(&self) -> ResizeAdoptionDeclaration
   {
      match self.resize_adoption_timeout_seconds
      {
         Some(timeout_seconds) => ResizeAdoptionDeclaration {
            acknowledges_resize: true,
            adoption_timeout_seconds: timeout_seconds,
         },
         None => ResizeAdoptionDeclaration::default(),
      }
   }

   /// The ready frame, then the latest answer to the pending resize.
   pub fn ready_frames(&self) -> io::Result<Vec<MessageFrame>>
   {
      let mut frames = vec![MessageFrame {
         topic: ContainerTopic::Healthy,
         payload: self.resize_adoption_declaration().encode_payload()?,
      }];
      if let Some(reply) = &self.pending_resource_delta_reply
      {
         frames.push(MessageFrame {
            topic: ContainerTopic::ResourceDelta,
            payload: reply.clone(),
         });
      }
      Ok(frames)
   }

   pub fn pending_resource_delta(&self) -> Option<&ResourceDelta>
   {
      self.pending_resource_delta.as_ref()
   }

   /// Answer the pending request; the answer echoes the request's CPU mode,
   /// CPU range, downscale flag and grace seconds. Adopted carries what the
   /// container now uses and may be sent more than once as adoption
   /// progresses; the latest wins. With an owned transport the answer is
   /// sent at once; otherwise it is queued for `drain_outbound`.
   fn answer_resource_delta(&mut self, delta_id: u64, answer: impl FnOnce(&mut ResourceDelta)) -> io::Result<()>
   {
      let mut reply = match &self.pending_resource_delta
      {
         Some(pending) if pending.delta_id == delta_id => pending.clone(),
         _ => return Err(invalid_data(format!("no pending resource delta {delta_id}"))),
      };
      reply.reason_code = ResourceDeltaReasonCode::Unspecified;
      reply.reason.clear();
      answer(&mut reply);
      let payload = reply.encode_payload()?;
      if reply.phase == ResourceDeltaPhase::Adopted
      {
         self.apply_resource_delta(&reply);
      }
      self.pending_resource_delta_reply = Some(payload.clone());
      let frame = MessageFrame {
         topic: ContainerTopic::ResourceDelta,
         payload,
      };
      if self.stream.is_some()
      {
         self.send_message_frame(&frame)
      }
      else
      {
         self.queue_message_frame(frame);
         Ok(())
      }
   }

   pub fn adopt_resource_delta(
      &mut self,
      delta_id: u64,
      logical_cores: u16,
      cpu_millis: u32,
      memory_mb: u32,
      storage_mb: u32,
   ) -> io::Result<()>
   {
      self.answer_resource_delta(delta_id, |reply| {
         reply.phase = ResourceDeltaPhase::Adopted;
         reply.logical_cores = logical_cores;
         reply.cpu_millis = cpu_millis;
         reply.memory_mb = memory_mb;
         reply.storage_mb = storage_mb;
      })
   }

   /// `code` says why in machine-readable form: `RelaunchRequired` when only
   /// a relaunch at the new size can do it, `BelowAllocated` when the target
   /// is below what the store has allocated.
   pub fn reject_resource_delta(
      &mut self,
      delta_id: u64,
      reason: &str,
      code: ResourceDeltaReasonCode,
   ) -> io::Result<()>
   {
      self.answer_resource_delta(delta_id, |reply| {
         reply.phase = ResourceDeltaPhase::Rejected;
         reply.reason_code = code;
         reply.reason = reason.to_owned();
      })
   }

   pub fn defer_resource_delta(
      &mut self,
      delta_id: u64,
      reason: &str,
      code: ResourceDeltaReasonCode,
   ) -> io::Result<()>
   {
      self.answer_resource_delta(delta_id, |reply| {
         reply.phase = ResourceDeltaPhase::Deferred;
         reply.reason_code = code;
         reply.reason = reason.to_owned();
      })
   }

   fn apply_resource_delta(&mut self, delta: &ResourceDelta)
   {
      self.parameters.logical_cores = delta.logical_cores;
      self.parameters.memory_mb = delta.memory_mb;
      self.parameters.storage_mb = delta.storage_mb;
      if delta.cpu_mode == ResourceDeltaCpuMode::Dedicated
      {
         self.parameters.low_cpu = i32::from(delta.low_cpu);
         self.parameters.high_cpu = i32::from(delta.high_cpu);
      }
   }

   pub fn signal_runtime_ready(&mut self) -> io::Result<()>
   {
      self.send_empty(ContainerTopic::RuntimeReady)
   }

   pub fn with_control_policy(mut self, control_policy: ControlPolicy) -> Self
   {
      self.control_policy = control_policy;
      self
   }

   pub fn with_credentials_refresh_ack(mut self) -> Self
   {
      self.control_policy.credentials_refresh_ack = true;
      self
   }

   pub fn shutdown_requested(&self) -> bool
   {
      self.shutdown_requested
   }

   pub fn publish_statistic(&mut self, metric: MetricPair) -> io::Result<()>
   {
      self.publish_statistics(&[metric])
   }

   pub fn publish_statistics(&mut self, metrics: &[MetricPair]) -> io::Result<()>
   {
      self.send_frame(ContainerTopic::Statistics, &encode_metric_pairs(metrics))
   }

   pub fn acknowledge_credentials_refresh(&mut self) -> io::Result<()>
   {
      self.send_empty(ContainerTopic::CredentialsRefresh)
   }

   /// Sends the acknowledgement for a retirement the application has durably
   /// applied. Needed only when `Dispatch::stateful_member_retired` returned
   /// false.
   pub fn acknowledge_stateful_member_retired(
      &mut self,
      retirement: &StatefulMemberRetirement,
   ) -> io::Result<()>
   {
      let payload = build_stateful_member_retired_ack_payload(retirement)?;
      self.send_frame(ContainerTopic::StatefulMemberRetired, &payload)
   }

   /// Queues the ready frame, then the latest answer to the pending resize.
   pub fn queue_ready(&mut self) -> io::Result<()>
   {
      for frame in self.ready_frames()?
      {
         self.queue_message_frame(frame);
      }
      Ok(())
   }

   pub fn queue_runtime_ready(&mut self)
   {
      self.queue_empty(ContainerTopic::RuntimeReady);
   }

   pub fn queue_statistics(&mut self, metrics: &[MetricPair])
   {
      self.queue_message_frame(MessageFrame {
         topic: ContainerTopic::Statistics,
         payload: encode_metric_pairs(metrics),
      });
   }

   pub fn queue_credentials_refresh_ack(&mut self)
   {
      self.queue_empty(ContainerTopic::CredentialsRefresh);
   }

   /// Queues the acknowledgement for a retirement the application has durably
   /// applied. Needed only when `Dispatch::stateful_member_retired` returned
   /// false.
   pub fn queue_stateful_member_retired_ack(
      &mut self,
      retirement: &StatefulMemberRetirement,
   ) -> io::Result<()>
   {
      let payload = build_stateful_member_retired_ack_payload(retirement)?;
      self.queue_message_frame(MessageFrame {
         topic: ContainerTopic::StatefulMemberRetired,
         payload,
      });
      Ok(())
   }

   pub fn queue_message_frame(&mut self, frame: MessageFrame)
   {
      self.queued_outbound.push(frame);
   }

   /// Status of one of this member's advertised services, by role and shard
   /// group.  Before the first notice it is unknown (and not the holder).
   pub fn single_holder_state(&self, role: ServiceRole, shard_group: u32) -> SingleHolderState
   {
      self.single_holder_states.get(&(role, shard_group)).copied().unwrap_or_default()
   }

   pub fn drain_outbound(&mut self) -> Vec<MessageFrame>
   {
      self.drain_queued_outbound()
   }

   pub fn drain_outbound_bytes(&mut self) -> io::Result<Vec<Vec<u8>>>
   {
      encode_message_frames(&self.drain_queued_outbound())
   }

   pub fn handle_message_frame(&mut self, frame: &MessageFrame) -> io::Result<Vec<MessageFrame>>
   {
      match frame.topic
      {
         ContainerTopic::None => {
            self.with_dispatch(|dispatch, hub| dispatch.end_of_dynamic_args(hub));
         }
         ContainerTopic::Ping => {
            self.queue_empty(ContainerTopic::Ping);
         }
         ContainerTopic::Pong
         | ContainerTopic::Healthy
         | ContainerTopic::RuntimeReady
         | ContainerTopic::Statistics
         | ContainerTopic::TaskResult => {}
         ContainerTopic::StatefulStoreReceipt
         | ContainerTopic::StatefulStoreSeedAuthority
         | ContainerTopic::StatefulStoreSourceCut
         | ContainerTopic::StatefulStoreProofRecovery
         | ContainerTopic::StatefulShardGroups
         | ContainerTopic::ConditionalHandoff => {}
         ContainerTopic::Stop => {
            self.shutdown_requested = true;
            self.with_dispatch(|dispatch, hub| dispatch.begin_shutdown(hub));
         }
         ContainerTopic::AdvertisementPairing => {
            let pairing = Pairing::decode_payload(&frame.payload)?;
            self.with_dispatch(|dispatch, hub| dispatch.advertisement_pairing(hub, pairing));
         }
         ContainerTopic::SubscriptionPairing => {
            let pairing = Pairing::decode_payload(&frame.payload)?;
            self.with_dispatch(|dispatch, hub| dispatch.subscription_pairing(hub, pairing));
         }
         ContainerTopic::Message => {
            self.with_dispatch(|dispatch, hub| {
               dispatch.message_from_prodigy(hub, &frame.payload)
            });
         }
         ContainerTopic::ResourceDelta => {
            let request = ResourceDelta::decode_payload(&frame.payload)?;
            if request.phase == ResourceDeltaPhase::Request
            {
               // The Neuron re-sends a pending request on every connection.
               // The same delta ID is the same resize: repeat the latest
               // answer.
               if self.pending_resource_delta.as_ref().map(|pending| pending.delta_id) == Some(request.delta_id)
               {
                  if let Some(reply) = self.pending_resource_delta_reply.clone()
                  {
                     self.queue_message_frame(MessageFrame {
                        topic: ContainerTopic::ResourceDelta,
                        payload: reply,
                     });
                  }
               }
               else
               {
                  self.pending_resource_delta = Some(request.clone());
                  self.pending_resource_delta_reply = None;
                  if self.resize_adoption_timeout_seconds.is_none()
                  {
                     // Undeclared: the Neuron's own step completed the resize.
                     self.apply_resource_delta(&request);
                  }
                  self.with_dispatch(|dispatch, hub| dispatch.resource_delta(hub, request));
               }
            }
         }
         ContainerTopic::DatacenterUniqueTag => {
            let mut reader = Reader::new(&frame.payload);
            self.parameters.datacenter_unique_tag = reader.u8()?;
            reader.finish()?;
         }
         ContainerTopic::CredentialsRefresh => {
            if !frame.payload.is_empty()
            {
               let delta = CredentialDelta::decode(&frame.payload)?;
               self.with_dispatch(|dispatch, hub| dispatch.credentials_refresh(hub, delta));
               if self.control_policy.credentials_refresh_ack
               {
                  self.queue_credentials_refresh_ack();
               }
            }
         }
         ContainerTopic::WormholesRefresh => {
            self.with_dispatch(|dispatch, hub| dispatch.wormholes_refresh(hub, &frame.payload));
         }
         ContainerTopic::StatefulMemberRetired => {
            let retirement = decode_stateful_member_retirement_payload(&frame.payload)?;
            if self.with_dispatch(|dispatch, hub| dispatch.stateful_member_retired(hub, retirement))
            {
               self.queue_stateful_member_retired_ack(&retirement)?;
            }
         }
         ContainerTopic::SingleHolder => {
            let notice = SingleHolderNotice::decode_payload(&frame.payload)?;
            self.single_holder_states.insert(
               (notice.role, notice.shard_group),
               SingleHolderState {
                  known: true,
                  generation: notice.generation,
                  is_holder: notice.is_holder,
               },
            );
            self.with_dispatch(|dispatch, hub| {
               dispatch.single_holder(
                  hub,
                  notice.role,
                  notice.shard_group,
                  notice.generation,
                  notice.is_holder,
               )
            });
         }
      }

      Ok(self.drain_queued_outbound())
   }

   fn with_dispatch<T>(&mut self, f: impl FnOnce(&mut D, &mut Self) -> T) -> T
   {
      let mut dispatch = self.dispatch.take().expect("missing dispatch");
      let result = f(&mut dispatch, self);
      self.dispatch = Some(dispatch);
      result
   }

   fn send_empty(&mut self, topic: ContainerTopic) -> io::Result<()>
   {
      self.send_frame(topic, &[])
   }

   fn queue_empty(&mut self, topic: ContainerTopic)
   {
      self.queue_message_frame(MessageFrame {
         topic,
         payload: Vec::new(),
      });
   }

   fn drain_queued_outbound(&mut self) -> Vec<MessageFrame>
   {
      std::mem::take(&mut self.queued_outbound)
   }

   pub fn send_message_frame(&mut self, frame: &MessageFrame) -> io::Result<()>
   {
      self.send_frame(frame.topic, &frame.payload)
   }

   fn send_frame(&mut self, topic: ContainerTopic, payload: &[u8]) -> io::Result<()>
   {
      let stream = self
         .stream
         .as_mut()
         .ok_or_else(|| invalid_data("hub has no owned transport"))?;
      let encoded = build_message_frame(topic, payload)?;
      stream.write_all(&encoded)
   }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FrameHeader
{
   size: u32,
   topic: ContainerTopic,
   padding: u8,
   header_size: u8,
}

impl FrameHeader
{
   fn decode(bytes: &[u8; FRAME_HEADER_SIZE]) -> io::Result<Self>
   {
      let size = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
      let topic = ContainerTopic::from_u16(u16::from_le_bytes(bytes[4..6].try_into().unwrap()))?;
      let padding = bytes[6];
      let header_size = bytes[7];

      if header_size as usize != FRAME_HEADER_SIZE
      {
         return Err(invalid_data("invalid frame header size"));
      }

      if size < FRAME_HEADER_SIZE as u32
      {
         return Err(invalid_data("invalid frame size"));
      }

      if usize::try_from(size).map_or(true, |size| size > MAX_MESSAGE_FRAME_BYTES)
      {
         return Err(invalid_data("frame exceeds limit"));
      }

      if padding as usize >= FRAME_ALIGNMENT
      {
         return Err(invalid_data("invalid frame padding"));
      }

      if usize::try_from(size).map_err(|_| invalid_data("frame too large"))? % FRAME_ALIGNMENT
         != 0
      {
         return Err(invalid_data("frame size must be 16-byte aligned"));
      }

      if padding as u32 > size - FRAME_HEADER_SIZE as u32
      {
         return Err(invalid_data("frame padding exceeds payload"));
      }

      Ok(Self {
         size,
         topic,
         padding,
         header_size,
      })
   }
}

pub fn build_message_frame(topic: ContainerTopic, payload: &[u8]) -> io::Result<Vec<u8>>
{
   let message_bytes = FRAME_HEADER_SIZE
      .checked_add(payload.len())
      .ok_or_else(|| invalid_data("frame too large"))?;
   let padding = (FRAME_ALIGNMENT - (message_bytes % FRAME_ALIGNMENT)) % FRAME_ALIGNMENT;
   let total_size = message_bytes
      .checked_add(padding)
      .ok_or_else(|| invalid_data("frame too large"))?;
   if total_size > MAX_MESSAGE_FRAME_BYTES
   {
      return Err(invalid_data("frame exceeds limit"));
   }
   let total_size_u32 = checked_u32(total_size)?;

   let mut frame = Vec::with_capacity(total_size);
   frame.extend_from_slice(&total_size_u32.to_le_bytes());
   frame.extend_from_slice(&(topic as u16).to_le_bytes());
   frame.push(padding as u8);
   frame.push(FRAME_HEADER_SIZE as u8);
   frame.extend_from_slice(payload);
   frame.resize(total_size, 0);
   Ok(frame)
}

/// The ready frame always carries the resize adoption declaration.
pub fn build_ready_frame(declaration: &ResizeAdoptionDeclaration) -> io::Result<Vec<u8>>
{
   build_message_frame(ContainerTopic::Healthy, &declaration.encode_payload()?)
}

pub fn build_resource_delta_frame(delta: &ResourceDelta) -> io::Result<Vec<u8>>
{
   build_message_frame(ContainerTopic::ResourceDelta, &delta.encode_payload()?)
}

pub fn build_runtime_ready_frame() -> io::Result<Vec<u8>>
{
   build_message_frame(ContainerTopic::RuntimeReady, &[])
}

pub fn build_statistics_frame(metrics: &[MetricPair]) -> io::Result<Vec<u8>>
{
   build_message_frame(ContainerTopic::Statistics, &encode_metric_pairs(metrics))
}

pub fn build_credentials_refresh_ack_frame() -> io::Result<Vec<u8>>
{
   build_message_frame(ContainerTopic::CredentialsRefresh, &[])
}

pub fn encode_message_frames(frames: &[MessageFrame]) -> io::Result<Vec<Vec<u8>>>
{
   let mut encoded = Vec::with_capacity(frames.len());
   for frame in frames
   {
      encoded.push(build_message_frame(frame.topic, &frame.payload)?);
   }

   Ok(encoded)
}

pub fn parse_message_frame(bytes: &[u8]) -> io::Result<MessageFrame>
{
   if bytes.len() < FRAME_HEADER_SIZE
   {
      return Err(invalid_data("truncated frame"));
   }

   let header = FrameHeader::decode(bytes[0..FRAME_HEADER_SIZE].try_into().unwrap())?;
   let remaining = usize::try_from(header.size).map_err(|_| invalid_data("frame too large"))?;
   if remaining != bytes.len()
   {
      return Err(invalid_data("frame size does not match buffer length"));
   }

   let payload_len = remaining - FRAME_HEADER_SIZE - header.padding as usize;
   Ok(MessageFrame {
      topic: header.topic,
      payload: bytes[FRAME_HEADER_SIZE..FRAME_HEADER_SIZE + payload_len].to_vec(),
   })
}

impl FrameDecoder
{
   pub fn feed(&mut self, bytes: &[u8]) -> io::Result<Vec<MessageFrame>>
   {
      self.buffer.extend_from_slice(bytes);
      let mut frames = Vec::new();
      while let Some((frame, consumed)) = try_extract_frame(&self.buffer)?
      {
         frames.push(frame);
         self.buffer.drain(0..consumed);
      }

      Ok(frames)
   }
}

fn read_frame(reader: &mut impl Read) -> io::Result<Option<MessageFrame>>
{
   let mut header_bytes = [0u8; FRAME_HEADER_SIZE];
   if !read_exact_or_eof(reader, &mut header_bytes)?
   {
      return Ok(None);
   }

   let header = FrameHeader::decode(&header_bytes)?;
   let remaining = usize::try_from(header.size).map_err(|_| invalid_data("frame too large"))?
      - FRAME_HEADER_SIZE;
   let payload_len = remaining - header.padding as usize;

   let mut payload_and_padding = vec![0u8; remaining];
   reader.read_exact(&mut payload_and_padding)?;
   payload_and_padding.truncate(payload_len);
   Ok(Some(MessageFrame {
      topic: header.topic,
      payload: payload_and_padding,
   }))
}

fn encode_metric_pairs(metrics: &[MetricPair]) -> Vec<u8>
{
   let mut writer = Writer::new();
   for metric in metrics
   {
      writer.u64(metric.key);
      writer.u64(metric.value);
   }
   writer.finish()
}

fn try_extract_frame(bytes: &[u8]) -> io::Result<Option<(MessageFrame, usize)>>
{
   if bytes.len() < FRAME_HEADER_SIZE
   {
      return Ok(None);
   }

   let header = FrameHeader::decode(bytes[0..FRAME_HEADER_SIZE].try_into().unwrap())?;
   let total_size = usize::try_from(header.size).map_err(|_| invalid_data("frame too large"))?;
   if total_size > bytes.len()
   {
      return Ok(None);
   }

   let frame = parse_message_frame(&bytes[..total_size])?;
   Ok(Some((frame, total_size)))
}

fn read_exact_or_eof(reader: &mut impl Read, buffer: &mut [u8]) -> io::Result<bool>
{
   let mut offset = 0usize;
   while offset < buffer.len()
   {
      match reader.read(&mut buffer[offset..])?
      {
         0 if offset == 0 => return Ok(false),
         0 => {
            return Err(io::Error::new(
               io::ErrorKind::UnexpectedEof,
               "unexpected eof",
            ))
         }
         read => offset += read,
      }
   }

   Ok(true)
}

fn read_all_from_fd(fd: RawFd) -> io::Result<Vec<u8>>
{
   let mut file = unsafe { File::from_raw_fd(fd) };
   file.seek(SeekFrom::Start(0))?;
   let mut bytes = Vec::new();
   (&mut file).take(MAX_MESSAGE_FRAME_BYTES as u64 + 1).read_to_end(&mut bytes)?;
   if bytes.len() > MAX_MESSAGE_FRAME_BYTES
   {
      return Err(invalid_data("bootstrap payload exceeds limit"));
   }
   Ok(bytes)
}

fn encode_vec<T>(
   writer: &mut Writer,
   items: &[T],
   encode_item: impl Fn(&T, &mut Writer) -> io::Result<()>,
) -> io::Result<()>
{
   writer.u32(checked_u32(items.len())?);
   for item in items
   {
      encode_item(item, writer)?;
   }

   Ok(())
}

fn decode_vec<T>(
   reader: &mut Reader<'_>,
   min_element_bytes: usize,
   decode_item: impl Fn(&mut Reader<'_>) -> io::Result<T>,
) -> io::Result<Vec<T>>
{
   let count = reader.collection_count(min_element_bytes)?;
   // Grow only as items decode: a hostile count must never become an
   // allocation before its bytes are proven present.
   let mut items = Vec::new();
   for _ in 0..count
   {
      items.push(decode_item(reader)?);
   }

   Ok(items)
}

fn encode_string_vec(writer: &mut Writer, values: &[String]) -> io::Result<()>
{
   encode_vec(writer, values, |value, inner| inner.string(value))
}

fn decode_string_vec(reader: &mut Reader<'_>) -> io::Result<Vec<String>>
{
   decode_vec(reader, WIRE_STRING_MIN_BYTES, |inner| inner.string())
}

fn checked_u32(value: usize) -> io::Result<u32>
{
   u32::try_from(value).map_err(|_| invalid_data("value exceeds u32"))
}

fn invalid_data(message: impl Into<String>) -> io::Error
{
   io::Error::new(io::ErrorKind::InvalidData, message.into())
}

struct Reader<'a>
{
   bytes: &'a [u8],
   offset: usize,
}

impl<'a> Reader<'a> {
   fn new(bytes: &'a [u8]) -> Self
   {
      Self { bytes, offset: 0 }
   }

   fn raw(&mut self, count: usize) -> io::Result<&'a [u8]>
   {
      let end = self
         .offset
         .checked_add(count)
         .ok_or_else(|| invalid_data("overflow"))?;
      if end > self.bytes.len()
      {
         return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated input",
         ));
      }

      let slice = &self.bytes[self.offset..end];
      self.offset = end;
      Ok(slice)
   }

   fn remaining(&self) -> usize { self.bytes.len().saturating_sub(self.offset) }

   fn header(&mut self, expected: &[u8; 8]) -> io::Result<()>
   {
      let found = self.raw(8)?;
      if found != expected
      {
         return Err(invalid_data("invalid wire magic"));
      }

      Ok(())
   }

   fn finish(&self) -> io::Result<()>
   {
      if self.offset == self.bytes.len()
      {
         Ok(())
      }
      else
      {
         Err(invalid_data("trailing bytes"))
      }
   }

   fn u8(&mut self) -> io::Result<u8>
   {
      Ok(self.raw(1)?[0])
   }

   fn boolean(&mut self) -> io::Result<bool>
   {
      match self.u8()?
      {
         0 => Ok(false),
         1 => Ok(true),
         value => Err(invalid_data(format!("invalid bool value {value}"))),
      }
   }

   fn u16(&mut self) -> io::Result<u16>
   {
      Ok(u16::from_le_bytes(self.raw(2)?.try_into().unwrap()))
   }

   fn collection_count(&mut self, min_element_bytes: usize) -> io::Result<usize>
   {
      let count = self.u32()? as usize;
      if count > MAX_WIRE_COLLECTION_ELEMENTS
      {
         return Err(invalid_data("wire collection exceeds limit"));
      }
      if count > self.remaining() / min_element_bytes
      {
         return Err(invalid_data("wire collection exceeds remaining payload"));
      }
      Ok(count)
   }

   fn u32(&mut self) -> io::Result<u32>
   {
      Ok(u32::from_le_bytes(self.raw(4)?.try_into().unwrap()))
   }

   fn i32(&mut self) -> io::Result<i32>
   {
      Ok(self.u32()? as i32)
   }

   fn u64(&mut self) -> io::Result<u64>
   {
      Ok(u64::from_le_bytes(self.raw(8)?.try_into().unwrap()))
   }

   fn i64(&mut self) -> io::Result<i64>
   {
      Ok(self.u64()? as i64)
   }

   fn string(&mut self) -> io::Result<String>
   {
      let bytes = self.bytes()?;
      String::from_utf8(bytes).map_err(|_| invalid_data("invalid utf-8 string"))
   }

   fn bytes(&mut self) -> io::Result<Vec<u8>>
   {
      let length = self.u32()? as usize;
      Ok(self.raw(length)?.to_vec())
   }
}

struct Writer
{
   bytes: Vec<u8>,
}

impl Writer
{
   fn new() -> Self
   {
      Self { bytes: Vec::new() }
   }

   fn finish(self) -> Vec<u8>
   {
      self.bytes
   }

   fn raw(&mut self, bytes: &[u8])
   {
      self.bytes.extend_from_slice(bytes);
   }

   fn header(&mut self, magic: &[u8; 8])
   {
      self.raw(magic);
   }

   fn u8(&mut self, value: u8)
   {
      self.bytes.push(value);
   }

   fn boolean(&mut self, value: bool)
   {
      self.u8(u8::from(value));
   }

   fn u16(&mut self, value: u16)
   {
      self.raw(&value.to_le_bytes());
   }

   fn u32(&mut self, value: u32)
   {
      self.raw(&value.to_le_bytes());
   }

   fn i32(&mut self, value: i32)
   {
      self.raw(&value.to_le_bytes());
   }

   fn u64(&mut self, value: u64)
   {
      self.raw(&value.to_le_bytes());
   }

   fn i64(&mut self, value: i64)
   {
      self.raw(&value.to_le_bytes());
   }

   fn string(&mut self, value: &str) -> io::Result<()>
   {
      self.bytes(value.as_bytes())
   }

   fn bytes(&mut self, value: &[u8]) -> io::Result<()>
   {
      self.u32(checked_u32(value.len())?);
      self.raw(value);
      Ok(())
   }
}

/// A dedicated-CPU container's cores as the kernel holds them now.
/// `ContainerParameters::low_cpu` and `high_cpu` are only the cores the
/// container launched on: the Neuron may move them while it runs (a defrag
/// shifts them, an in-place step extends them) and re-pins every pinned
/// thread to the same index.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContainerCpuRange
{
   pub low_cpu: i32,
   pub high_cpu: i32,
}

#[cfg(target_os = "linux")]
mod container_cpu
{
   // cpu_set_t: 1024 bits.
   pub type CpuSet = [u64; 16];

   extern "C" {
      fn sched_setaffinity(pid: i32, size: usize, mask: *const CpuSet) -> i32;
      fn sched_getaffinity(pid: i32, size: usize, mask: *mut CpuSet) -> i32;
   }

   pub fn set_this_thread(mask: &CpuSet) -> std::io::Result<()>
   {
      // pid 0 is the calling thread.
      if unsafe { sched_setaffinity(0, std::mem::size_of::<CpuSet>(), mask) } == 0
      {
         Ok(())
      }
      else
      {
         Err(std::io::Error::last_os_error())
      }
   }

   pub fn this_thread() -> std::io::Result<CpuSet>
   {
      let mut mask: CpuSet = [0; 16];
      if unsafe { sched_getaffinity(0, std::mem::size_of::<CpuSet>(), &mut mask) } == 0
      {
         Ok(mask)
      }
      else
      {
         Err(std::io::Error::last_os_error())
      }
   }
}

/// The container's current cores, one contiguous range. Containers do not
/// mount cgroupfs: a short-lived thread asks for every CPU and the kernel
/// clamps the request to the container's cpuset. A shared-CPU container may
/// not set its affinity, so it reads the shared cores it already has.
#[cfg(target_os = "linux")]
pub fn container_current_cpu_range() -> io::Result<ContainerCpuRange>
{
   let granted = std::thread::spawn(|| {
      let _ = container_cpu::set_this_thread(&[u64::MAX; 16]);
      container_cpu::this_thread()
   })
   .join()
   .map_err(|_| io::Error::new(io::ErrorKind::Other, "CPU range probe thread panicked"))??;
   let mut range: Option<ContainerCpuRange> = None;
   for cpu in 0..1024i32
   {
      if granted[(cpu / 64) as usize] & (1u64 << (cpu % 64)) == 0
      {
         continue;
      }
      range = match range
      {
         None => Some(ContainerCpuRange { low_cpu: cpu, high_cpu: cpu }),
         Some(current) if cpu == current.high_cpu + 1 => Some(ContainerCpuRange { low_cpu: current.low_cpu, high_cpu: cpu }),
         Some(_) => return Err(io::Error::new(io::ErrorKind::InvalidData, "the container's cores are not one contiguous range")),
      };
   }
   range.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "the container has no cores"))
}

/// Pin the calling thread to the index-th core of the container's current
/// range, then read the range again: if the Neuron moved the cores in
/// between, pin again on the new range. Returns the core. A move after this
/// returns is the Neuron's to follow.
#[cfg(target_os = "linux")]
pub fn pin_this_thread_to_container_cpu_index(index: u32) -> io::Result<i32>
{
   for _ in 0..16
   {
      let before = container_current_cpu_range()?;
      if i64::from(index) > i64::from(before.high_cpu - before.low_cpu)
      {
         return Err(io::Error::new(io::ErrorKind::InvalidInput, "the index is past the container's last core"));
      }
      let cpu = before.low_cpu + index as i32;
      let mut mask: container_cpu::CpuSet = [0; 16];
      mask[(cpu / 64) as usize] |= 1u64 << (cpu % 64);
      match container_cpu::set_this_thread(&mask)
      {
         Ok(()) => {}
         // EINVAL: the core left the container between the read and the pin.
         Err(error) if error.raw_os_error() == Some(22) => continue,
         Err(error) => return Err(error),
      }
      if container_current_cpu_range()? == before
      {
         return Ok(cpu);
      }
   }
   Err(io::Error::new(io::ErrorKind::WouldBlock, "the container's cores kept moving"))
}

#[cfg(test)]
mod tests {
   use super::*;
   use std::cell::RefCell;
   use std::io::Cursor;
   use std::rc::Rc;

   const FIXTURE_CREDENTIAL_BUNDLE: &[u8] =
      include_bytes!("../fixtures/startup.credential_bundle.full.bin");
   const FIXTURE_CREDENTIAL_DELTA: &[u8] =
      include_bytes!("../fixtures/startup.credential_delta.full.bin");
   const FIXTURE_CONTAINER_PARAMETERS: &[u8] =
      include_bytes!("../fixtures/startup.container_parameters.full.bin");
   const FIXTURE_HEALTHY_DECLARED_FRAME: &[u8] = include_bytes!("../fixtures/frame.healthy.declared.bin");
   const FIXTURE_HEALTHY_UNDECLARED_FRAME: &[u8] = include_bytes!("../fixtures/frame.healthy.undeclared.bin");
   const FIXTURE_HEALTHY_DECLARED_PAYLOAD: &[u8] = include_bytes!("../fixtures/payload.healthy.declared.bin");
   const FIXTURE_HEALTHY_UNDECLARED_PAYLOAD: &[u8] = include_bytes!("../fixtures/payload.healthy.undeclared.bin");
   const FIXTURE_CREDENTIALS_REFRESH_ACK_FRAME: &[u8] =
      include_bytes!("../fixtures/frame.credentials_refresh_ack.empty.bin");
   const FIXTURE_RESOURCE_DELTA_REQUEST_DEDICATED: &[u8] =
      include_bytes!("../fixtures/payload.resource_delta.request_dedicated.bin");
   const FIXTURE_RESOURCE_DELTA_REQUEST_SHARED: &[u8] =
      include_bytes!("../fixtures/payload.resource_delta.request_shared.bin");
   const FIXTURE_RESOURCE_DELTA_ADOPTED: &[u8] =
      include_bytes!("../fixtures/payload.resource_delta.adopted.bin");
   const FIXTURE_RESOURCE_DELTA_REJECTED_UNSPECIFIED: &[u8] =
      include_bytes!("../fixtures/payload.resource_delta.rejected_unspecified.bin");
   const FIXTURE_RESOURCE_DELTA_REJECTED_RELAUNCH_REQUIRED: &[u8] =
      include_bytes!("../fixtures/payload.resource_delta.rejected_relaunch_required.bin");
   const FIXTURE_RESOURCE_DELTA_REJECTED_BELOW_ALLOCATED: &[u8] =
      include_bytes!("../fixtures/payload.resource_delta.rejected_below_allocated.bin");
   const FIXTURE_RESOURCE_DELTA_DEFERRED: &[u8] =
      include_bytes!("../fixtures/payload.resource_delta.deferred.bin");
   const FIXTURE_RESOURCE_DELTA_REQUEST_DEDICATED_FRAME: &[u8] =
      include_bytes!("../fixtures/frame.resource_delta.request_dedicated.bin");
   const FIXTURE_RESOURCE_DELTA_ADOPTED_FRAME: &[u8] =
      include_bytes!("../fixtures/frame.resource_delta.adopted.bin");
   const FIXTURE_RESOURCE_DELTA_REJECTED_BELOW_ALLOCATED_FRAME: &[u8] =
      include_bytes!("../fixtures/frame.resource_delta.rejected_below_allocated.bin");
   const FIXTURE_RESOURCE_DELTA_DEFERRED_FRAME: &[u8] =
      include_bytes!("../fixtures/frame.resource_delta.deferred.bin");
   const FIXTURE_STATISTICS_FRAME: &[u8] = include_bytes!("../fixtures/frame.statistics.demo.bin");
   const FIXTURE_STATEFUL_MEMBER_RETIRED_PAYLOAD: &[u8] =
      include_bytes!("../fixtures/payload.stateful_member_retired.notice.bin");
   const FIXTURE_STATEFUL_MEMBER_RETIRED_FRAME: &[u8] =
      include_bytes!("../fixtures/frame.stateful_member_retired.notice.bin");
   const FIXTURE_STATEFUL_MEMBER_RETIRED_ACK_PAYLOAD: &[u8] =
      include_bytes!("../fixtures/payload.stateful_member_retired_ack.notice.bin");
   const FIXTURE_STATEFUL_MEMBER_RETIRED_ACK_FRAME: &[u8] =
      include_bytes!("../fixtures/frame.stateful_member_retired_ack.notice.bin");
   const FIXTURE_SINGLE_HOLDER_PAYLOAD: &[u8] =
      include_bytes!("../fixtures/payload.single_holder.holder.bin");
   const FIXTURE_SINGLE_HOLDER_FRAME: &[u8] =
      include_bytes!("../fixtures/frame.single_holder.holder.bin");
   const FIXTURE_SUBSCRIPTION_PAIRING_PAYLOAD: &[u8] =
      include_bytes!("../fixtures/payload.subscription_pairing.activate.bin");
   const FIXTURE_SUBSCRIPTION_PAIRING_FRAME: &[u8] =
      include_bytes!("../fixtures/frame.subscription_pairing.activate.bin");
   const FIXTURE_ADVERTISEMENT_PAIRING_PAYLOAD: &[u8] =
      include_bytes!("../fixtures/payload.advertisement_pairing.activate.bin");
   const FIXTURE_ADVERTISEMENT_PAIRING_FRAME: &[u8] =
      include_bytes!("../fixtures/frame.advertisement_pairing.activate.bin");

   // The canonical fixture values every SDK asserts.
   const CANONICAL_PAIRING_TOKEN: u64 = 0x0003_0100_0000_0003;
   const CANONICAL_DEPLOYMENT_ID: u64 = 0x0005_0000_0000_0009;

   fn ascending(first: u8) -> [u8; 16]
   {
      std::array::from_fn(|index| first + index as u8)
   }

   fn canonical_subscription() -> SubscriptionPairing
   {
      SubscriptionPairing {
         activate: true,
         role: ServiceRole::Clients,
         service_shard_group: 2,
         peer_shard_group: 2,
         port: 3210,
         secret: U128 { bytes: ascending(0x00) },
         address: U128 { bytes: ascending(0x20) },
         pairing_token: CANONICAL_PAIRING_TOKEN,
         peer_application_name: "Inventory".into(),
      }
   }

   fn canonical_advertisement() -> AdvertisementPairing
   {
      AdvertisementPairing {
         activate: true,
         role: ServiceRole::Clients,
         service_shard_group: 2,
         peer_shard_group: NO_SHARD_GROUP,
         port: 3210,
         secret: U128 { bytes: ascending(0x00) },
         address: U128 { bytes: ascending(0x20) },
         pairing_token: CANONICAL_PAIRING_TOKEN,
         peer_application_name: "Gateway".into(),
      }
   }

   // The pairing body written out field by field from the spec (2.3), apart
   // from the encoder under test.
   fn spec_pairing_payload(activate: u8, service_shard_group: u32, peer_shard_group: u32, name: &[u8]) -> Vec<u8>
   {
      let mut bytes = vec![1, activate, 1, 0];
      bytes.extend_from_slice(&service_shard_group.to_le_bytes());
      bytes.extend_from_slice(&peer_shard_group.to_le_bytes());
      bytes.extend_from_slice(&3210u16.to_le_bytes());
      bytes.extend_from_slice(&ascending(0x00));
      bytes.extend_from_slice(&ascending(0x20));
      bytes.extend_from_slice(&CANONICAL_PAIRING_TOKEN.to_le_bytes());
      bytes.push(name.len() as u8);
      bytes.extend_from_slice(name);
      bytes
   }

   #[derive(Clone, Default)]
   struct PairingDispatch
   {
      advertisements: Rc<RefCell<Vec<AdvertisementPairing>>>,
      subscriptions: Rc<RefCell<Vec<SubscriptionPairing>>>,
   }

   impl Dispatch for PairingDispatch
   {
      fn begin_shutdown(&mut self, _hub: &mut NeuronHub<Self>) {}

      fn advertisement_pairing(&mut self, _hub: &mut NeuronHub<Self>, pairing: AdvertisementPairing)
      {
         self.advertisements.borrow_mut().push(pairing);
      }

      fn subscription_pairing(&mut self, _hub: &mut NeuronHub<Self>, pairing: SubscriptionPairing)
      {
         self.subscriptions.borrow_mut().push(pairing);
      }
   }

   #[test]
   fn service_role_values_match_the_cpp_enum()
   {
      let roles = [
         (ServiceRole::Clients, 1u8),
         (ServiceRole::Siblings, 2),
         (ServiceRole::Cousins, 3),
         (ServiceRole::Seeding, 4),
         (ServiceRole::Sharding, 5),
      ];
      for (role, value) in roles
      {
         assert_eq!(role as u8, value);
         assert_eq!(ServiceRole::from_u8(value), Some(role));
         assert_eq!(role.bit(), 1 << value);
      }
      for invalid in [0u8, 6, 255]
      {
         assert_eq!(ServiceRole::from_u8(invalid), None);
      }
      assert_eq!(NO_SHARD_GROUP, 0xFFFF_FFFF);
      assert_eq!(MAX_APPLICATION_NAME_BYTES, 96);
      assert!(application_name_valid(b"Inventory"));
      assert!(application_name_valid(b"a.b-c_9"));
      assert!(application_name_valid(&[b'x'; 96]));
      assert!(!application_name_valid(b""));
      assert!(!application_name_valid(&[b'x'; 97]));
      assert!(!application_name_valid(b"in ventory"));
      assert!(!application_name_valid(b"in/ventory"));
      assert!(!application_name_valid(b"9lives"));
      assert!(!application_name_valid(b"12345"));
      assert!(!application_name_valid(&[b'a', 0x80]));
   }

   #[test]
   fn pairing_frames_match_the_spec_and_fixtures()
   {
      let subscription = canonical_subscription();
      let advertisement = canonical_advertisement();
      let subscription_bytes = spec_pairing_payload(1, 2, 2, b"Inventory");
      let advertisement_bytes = spec_pairing_payload(1, 2, NO_SHARD_GROUP, b"Gateway");
      assert_eq!(subscription_bytes.len(), PAIRING_FRAME_FIXED_BYTES + 9);
      assert_eq!(advertisement_bytes.len(), PAIRING_FRAME_FIXED_BYTES + 7);

      assert_eq!(subscription.encode_payload().unwrap(), subscription_bytes);
      assert_eq!(advertisement.encode_payload().unwrap(), advertisement_bytes);
      assert_eq!(Pairing::decode_payload(&subscription_bytes).unwrap(), subscription);
      assert_eq!(Pairing::decode_payload(&advertisement_bytes).unwrap(), advertisement);

      // The shared fixture corpus carries the same bytes.
      assert_eq!(FIXTURE_SUBSCRIPTION_PAIRING_PAYLOAD, subscription_bytes.as_slice());
      assert_eq!(FIXTURE_ADVERTISEMENT_PAIRING_PAYLOAD, advertisement_bytes.as_slice());
      assert_eq!(
         build_message_frame(ContainerTopic::SubscriptionPairing, &subscription_bytes).unwrap(),
         FIXTURE_SUBSCRIPTION_PAIRING_FRAME
      );
      assert_eq!(
         build_message_frame(ContainerTopic::AdvertisementPairing, &advertisement_bytes).unwrap(),
         FIXTURE_ADVERTISEMENT_PAIRING_FRAME
      );

      // A revocation decodes with activate false.
      let revoked = Pairing::decode_payload(&spec_pairing_payload(0, 2, 2, b"Inventory")).unwrap();
      assert!(!revoked.activate);
      assert_eq!(revoked.secret, subscription.secret);

      // The hub hands each topic's record to its callback.
      let dispatch = PairingDispatch::default();
      let advertisements = dispatch.advertisements.clone();
      let subscriptions = dispatch.subscriptions.clone();
      let mut hub = NeuronHub::new_borrowed_transport(ContainerParameters::default(), dispatch).unwrap();
      let frames = [
         parse_message_frame(&build_message_frame(ContainerTopic::SubscriptionPairing, &subscription_bytes).unwrap())
            .unwrap(),
         parse_message_frame(&build_message_frame(ContainerTopic::AdvertisementPairing, &advertisement_bytes).unwrap())
            .unwrap(),
      ];
      for frame in &frames
      {
         assert!(hub.handle_message_frame(frame).unwrap().is_empty());
      }
      assert_eq!(*subscriptions.borrow(), vec![subscription]);
      assert_eq!(*advertisements.borrow(), vec![advertisement]);
   }

   // The string values of `key` in manifest.json's "malformed" list, in order.
   fn malformed_manifest_values(manifest: &str, key: &str) -> Vec<String>
   {
      let start = manifest.find("\"malformed\"").expect("manifest has no malformed list");
      let pattern = format!("\"{key}\": \"");
      manifest[start..]
         .match_indices(&pattern)
         .map(|(index, _)| {
            let value = &manifest[start + index + pattern.len()..];
            value[..value.find('"').unwrap()].to_string()
         })
         .collect()
   }

   // Every shared malformed fixture must be rejected by the decoder it targets.
   #[test]
   fn malformed_fixtures_are_rejected()
   {
      let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures");
      let manifest = std::fs::read_to_string(directory.join("manifest.json")).unwrap();
      let decoders = malformed_manifest_values(&manifest, "decoder");
      let files = malformed_manifest_values(&manifest, "file");
      assert!(!files.is_empty());
      assert_eq!(decoders.len(), files.len());
      for (decoder, file) in decoders.iter().zip(&files)
      {
         let bytes = std::fs::read(directory.join(file)).unwrap();
         let rejected = match decoder.as_str()
         {
            "pairingPayload" => Pairing::decode_payload(&bytes).is_err(),
            "containerParameters" => ContainerParameters::decode(&bytes).is_err(),
            "singleHolderNotice" => SingleHolderNotice::decode_payload(&bytes).is_err(),
            "statefulMemberRetiredNotice" => decode_stateful_member_retirement_payload(&bytes).is_err(),
            other => panic!("unknown malformed decoder {other}"),
         };
         assert!(rejected, "{file} was accepted");
      }
   }

   #[test]
   fn pairing_frames_reject_malformed_bodies()
   {
      let valid = spec_pairing_payload(1, 2, 2, b"Inventory");
      let mutated = |offset: usize, value: u8| -> Vec<u8> {
         let mut bytes = valid.clone();
         bytes[offset] = value;
         bytes
      };

      let mut rejects: Vec<Vec<u8>> = Vec::new();
      // Every truncation, and a trailing byte.
      for length in 0..valid.len()
      {
         rejects.push(valid[..length].to_vec());
      }
      let mut long = valid.clone();
      long.push(b'x');
      rejects.push(long);
      // version 0 and 2, activate 2, role 0/6/255, reserved 1.
      rejects.extend([mutated(0, 0), mutated(0, 2), mutated(1, 2)]);
      rejects.extend([mutated(2, 0), mutated(2, 6), mutated(2, 255), mutated(3, 1)]);
      // Name length 0, a name byte outside the alphabet, and a name length
      // that disagrees with the bytes present.
      rejects.push(spec_pairing_payload(1, 2, 2, b""));
      rejects.push(spec_pairing_payload(1, 2, 2, b"Inven tory"));
      rejects.push(spec_pairing_payload(1, 2, 2, b"Inven/tory"));
      rejects.push(spec_pairing_payload(1, 2, 2, &[b'I', 0xC3, 0xA9]));
      rejects.push(mutated(54, 10));
      rejects.push(mutated(54, 8));
      // Name length 97, even with all 97 bytes present.
      rejects.push(spec_pairing_payload(1, 2, 2, &[b'x'; 97]));
      assert!(Pairing::decode_payload(&spec_pairing_payload(1, 2, 2, &[b'x'; 96])).is_ok());

      let dispatch = PairingDispatch::default();
      let advertisements = dispatch.advertisements.clone();
      let subscriptions = dispatch.subscriptions.clone();
      let mut hub = NeuronHub::new_borrowed_transport(ContainerParameters::default(), dispatch).unwrap();
      for bad in rejects
      {
         let error = Pairing::decode_payload(&bad).unwrap_err();
         assert!(
            matches!(error.kind(), io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof),
            "{bad:?}: {error}"
         );
         for topic in [ContainerTopic::SubscriptionPairing, ContainerTopic::AdvertisementPairing]
         {
            let frame = MessageFrame {
               topic,
               payload: bad.clone(),
            };
            assert!(hub.handle_message_frame(&frame).is_err());
         }
      }
      assert!(subscriptions.borrow().is_empty());
      assert!(advertisements.borrow().is_empty());

      // The encoder refuses what the decoder rejects.
      let mut unnamed = canonical_subscription();
      unnamed.peer_application_name.clear();
      assert!(unnamed.encode_payload().is_err());
      unnamed.peer_application_name = "a b".into();
      assert!(unnamed.encode_payload().is_err());
   }

   #[derive(Clone, Debug, Eq, PartialEq)]
   struct SingleHolderEvent
   {
      role: ServiceRole,
      shard_group: u32,
      generation: u64,
      is_holder: bool,
   }

   #[derive(Clone, Default)]
   struct SingleHolderDispatch
   {
      events: Rc<RefCell<Vec<SingleHolderEvent>>>,
   }

   impl Dispatch for SingleHolderDispatch
   {
      fn begin_shutdown(&mut self, _hub: &mut NeuronHub<Self>) {}

      fn single_holder(
         &mut self,
         _hub: &mut NeuronHub<Self>,
         role: ServiceRole,
         shard_group: u32,
         generation: u64,
         is_holder: bool,
      )
      {
         self.events.borrow_mut().push(SingleHolderEvent {
            role,
            shard_group,
            generation,
            is_holder,
         });
      }
   }

   #[cfg(target_os = "linux")]
   #[test]
   fn container_cpu_range_pins_to_an_index_of_the_current_range()
   {
      // Its own thread, so the test harness thread keeps its affinity.
      std::thread::spawn(|| {
         let range = match container_current_cpu_range()
         {
            Ok(range) => range,
            // This host's cpuset is not one contiguous range.
            Err(error) if error.kind() == io::ErrorKind::InvalidData => return,
            Err(error) => panic!("current range unreadable: {error}"),
         };
         assert!(range.low_cpu >= 0 && range.high_cpu >= range.low_cpu);
         let last = (range.high_cpu - range.low_cpu) as u32;
         assert_eq!(pin_this_thread_to_container_cpu_index(last).unwrap(), range.high_cpu);
         let mask = container_cpu::this_thread().unwrap();
         let set: Vec<i32> = (0..1024).filter(|cpu| mask[(cpu / 64) as usize] & (1u64 << (cpu % 64)) != 0).collect();
         assert_eq!(set, vec![range.high_cpu]);
         assert_eq!(container_current_cpu_range().unwrap(), range);
         assert_eq!(
            pin_this_thread_to_container_cpu_index(last + 1).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
         );
      })
      .join()
      .unwrap();
   }

   #[test]
   fn fixture_single_holder_notice()
   {
      // version 2, role clients, holder, reserved, shard group 2, generation 7.
      let spec = [2u8, 1, 1, 0, 2, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0];
      assert_eq!(FIXTURE_SINGLE_HOLDER_PAYLOAD, spec.as_slice());
      let notice = SingleHolderNotice::decode_payload(&spec).unwrap();
      assert_eq!(
         notice,
         SingleHolderNotice {
            role: ServiceRole::Clients,
            shard_group: 2,
            generation: 7,
            is_holder: true,
         }
      );
      assert_eq!(notice.encode_payload(), spec);
      assert_eq!(
         build_message_frame(ContainerTopic::SingleHolder, &spec).unwrap(),
         FIXTURE_SINGLE_HOLDER_FRAME
      );
      let frame = parse_message_frame(FIXTURE_SINGLE_HOLDER_FRAME).unwrap();
      assert_eq!(frame.topic, ContainerTopic::SingleHolder);
      assert_eq!(frame.topic as u16, 38);
      assert_eq!(frame.payload, spec);

      let dispatch = SingleHolderDispatch::default();
      let events = dispatch.events.clone();
      let mut hub = NeuronHub::new_borrowed_transport(ContainerParameters::default(), dispatch).unwrap();
      assert_eq!(hub.single_holder_state(ServiceRole::Clients, 2), SingleHolderState::default());

      assert!(hub.handle_message_frame(&frame).unwrap().is_empty());
      assert_eq!(
         *events.borrow(),
         vec![SingleHolderEvent {
            role: ServiceRole::Clients,
            shard_group: 2,
            generation: 7,
            is_holder: true,
         }]
      );
      let held = SingleHolderState {
         known: true,
         generation: 7,
         is_holder: true,
      };
      assert_eq!(hub.single_holder_state(ServiceRole::Clients, 2), held);
      assert_eq!(hub.single_holder_state(ServiceRole::Clients, 3), SingleHolderState::default());
      assert_eq!(hub.single_holder_state(ServiceRole::Siblings, 2), SingleHolderState::default());

      // Wrong size (15, 17, the 18-byte v1 shape), version 1 and 3, role
      // 0/6, is_holder 2, reserved 1, generation 0.
      let mut rejected: Vec<Vec<u8>> = Vec::new();
      rejected.push(spec[..15].to_vec());
      let mut long = spec.to_vec();
      long.push(0);
      rejected.push(long);
      let mut version1 = vec![1u8];
      version1.extend_from_slice(&((0x0102u64 << 48) | (1 << 40) | 1).to_le_bytes());
      version1.extend_from_slice(&7u64.to_le_bytes());
      version1.push(1);
      rejected.push(version1);
      for (index, value) in [(0usize, 1u8), (0, 3), (1, 0), (1, 6), (2, 2), (3, 1)]
      {
         let mut bad = spec.to_vec();
         bad[index] = value;
         rejected.push(bad);
      }
      let mut zero_generation = spec.to_vec();
      zero_generation[8..16].fill(0);
      rejected.push(zero_generation);
      for bad in rejected
      {
         assert!(SingleHolderNotice::decode_payload(&bad).is_err());
         let bad_frame = MessageFrame {
            topic: ContainerTopic::SingleHolder,
            payload: bad,
         };
         assert!(hub.handle_message_frame(&bad_frame).is_err());
      }
      assert_eq!(events.borrow().len(), 1);
      assert_eq!(hub.single_holder_state(ServiceRole::Clients, 2), held);

      // Latest wins: the ex-holder learns it lost the role.
      let mut lost = spec.to_vec();
      lost[8] = 8;
      lost[2] = 0;
      let mut lost_frame = MessageFrame {
         topic: ContainerTopic::SingleHolder,
         payload: lost,
      };
      hub.handle_message_frame(&lost_frame).unwrap();
      let lost_state = SingleHolderState {
         known: true,
         generation: 8,
         is_holder: false,
      };
      assert_eq!(hub.single_holder_state(ServiceRole::Clients, 2), lost_state);

      // Another shard group is tracked on its own.
      lost_frame.payload[4] = 3;
      hub.handle_message_frame(&lost_frame).unwrap();
      assert_eq!(
         events.borrow()[2],
         SingleHolderEvent {
            role: ServiceRole::Clients,
            shard_group: 3,
            generation: 8,
            is_holder: false,
         }
      );
      assert_eq!(hub.single_holder_state(ServiceRole::Clients, 3), lost_state);
      assert_eq!(hub.single_holder_state(ServiceRole::Clients, 2), lost_state);
   }

   struct NoopDispatch;

   impl Dispatch for NoopDispatch
   {
      fn begin_shutdown(&mut self, _hub: &mut NeuronHub<Self>) {}
   }

   struct QueueDispatch;

   impl Dispatch for QueueDispatch
   {
      fn begin_shutdown(&mut self, _hub: &mut NeuronHub<Self>) {}

      fn resource_delta(&mut self, hub: &mut NeuronHub<Self>, delta: ResourceDelta)
      {
         hub.adopt_resource_delta(delta.delta_id, 5, 5000, delta.memory_mb, delta.storage_mb).unwrap();
      }
   }

   #[derive(Clone)]
   struct RecordingDispatch
   {
      wormholes_refreshes: Rc<RefCell<Vec<Vec<u8>>>>,
   }

   impl Dispatch for RecordingDispatch
   {
      fn begin_shutdown(&mut self, _hub: &mut NeuronHub<Self>) {}

      fn wormholes_refresh(&mut self, _hub: &mut NeuronHub<Self>, payload: &[u8])
      {
         self.wormholes_refreshes.borrow_mut().push(payload.to_vec());
      }
   }

   struct RetirementDispatch
   {
      acknowledge: bool,
      applied: Rc<RefCell<Vec<StatefulMemberRetirement>>>,
   }

   impl Dispatch for RetirementDispatch
   {
      fn begin_shutdown(&mut self, _hub: &mut NeuronHub<Self>) {}

      fn stateful_member_retired(
         &mut self,
         _hub: &mut NeuronHub<Self>,
         retirement: StatefulMemberRetirement,
      ) -> bool
      {
         self.applied.borrow_mut().push(retirement);
         self.acknowledge
      }
   }

   #[test]
   fn stateful_member_retired_fixture_decodes_and_acks()
   {
      // version 2, sequence 9, container, address, shard group 2,
      // replacement container, replacement address.
      let mut spec = vec![2u8];
      spec.extend_from_slice(&9u64.to_le_bytes());
      spec.extend_from_slice(&ascending(0x40));
      spec.extend_from_slice(&ascending(0x50));
      spec.extend_from_slice(&2u32.to_le_bytes());
      spec.extend_from_slice(&ascending(0x60));
      spec.extend_from_slice(&ascending(0x70));
      assert_eq!(spec.len(), 77);
      assert_eq!(FIXTURE_STATEFUL_MEMBER_RETIRED_PAYLOAD, spec.as_slice());
      let mut spec_ack = vec![1u8];
      spec_ack.extend_from_slice(&9u64.to_le_bytes());
      spec_ack.extend_from_slice(&ascending(0x40));
      assert_eq!(FIXTURE_STATEFUL_MEMBER_RETIRED_ACK_PAYLOAD, spec_ack.as_slice());

      let retirement = decode_stateful_member_retirement_payload(&spec).unwrap();
      assert_eq!(
         retirement,
         StatefulMemberRetirement {
            sequence: 9,
            container_uuid: U128 { bytes: ascending(0x40) },
            address: U128 { bytes: ascending(0x50) },
            shard_group: 2,
            replacement_container_uuid: U128 { bytes: ascending(0x60) },
            replacement_address: U128 { bytes: ascending(0x70) },
         }
      );
      assert_eq!(build_stateful_member_retired_ack_payload(&retirement).unwrap(), spec_ack);
      assert_eq!(
         build_stateful_member_retired_ack_frame(&retirement).unwrap(),
         FIXTURE_STATEFUL_MEMBER_RETIRED_ACK_FRAME
      );

      let notice = parse_message_frame(FIXTURE_STATEFUL_MEMBER_RETIRED_FRAME).unwrap();
      assert_eq!(notice.topic, ContainerTopic::StatefulMemberRetired);
      assert_eq!(ContainerTopic::StatefulMemberRetired as u16, 37);
      assert_eq!(notice.payload, spec);

      // Topic 30 is Prodigy-internal and stays rejected; 37 parses.
      let mut topic30 = build_message_frame(ContainerTopic::Ping, &[]).unwrap();
      topic30[4..6].copy_from_slice(&30u16.to_le_bytes());
      assert!(parse_message_frame(&topic30).is_err());
      assert!(FrameDecoder::default().feed(&topic30).is_err());

      let mutated = |offset: usize, value: &[u8]| -> Vec<u8> {
         let mut bytes = spec.clone();
         bytes[offset..offset + value.len()].copy_from_slice(value);
         bytes
      };
      let mut long = spec.clone();
      long.push(0);
      // The 87-byte version 1 shape: sequence, application, deployment, then
      // the rest of the notice.
      let mut version1 = vec![1u8];
      version1.extend_from_slice(&9u64.to_le_bytes());
      version1.extend_from_slice(&0x1234u16.to_le_bytes());
      version1.extend_from_slice(&((0x1234u64 << 48) | 9).to_le_bytes());
      version1.extend_from_slice(&spec[9..]);
      let rejects = [
         spec[..76].to_vec(),
         long,
         mutated(0, &[1]),
         mutated(0, &[3]),
         version1,
         mutated(1, &[0; 8]),
         mutated(1, &[0xff; 8]),
         mutated(9, &[0; 16]),
         mutated(45, &spec[9..25]),
         mutated(45, &[0; 16]),
      ];
      for bad in &rejects
      {
         assert!(decode_stateful_member_retirement_payload(bad).is_err());
      }
      let no_replacement = decode_stateful_member_retirement_payload(&mutated(45, &[0; 32])).unwrap();
      assert_eq!(no_replacement.replacement_container_uuid, U128::default());

      let mut invalid = retirement;
      invalid.sequence = 0;
      assert_eq!(
         build_stateful_member_retired_ack_payload(&invalid).unwrap_err().kind(),
         io::ErrorKind::InvalidInput
      );
      invalid = retirement;
      invalid.container_uuid = U128::default();
      assert!(build_stateful_member_retired_ack_payload(&invalid).is_err());

      // Returning true auto-emits the acknowledgement.
      let applied = Rc::new(RefCell::new(Vec::new()));
      let parameters = ContainerParameters::default();
      let mut hub = NeuronHub::new_borrowed_transport(
         parameters.clone(),
         RetirementDispatch {
            acknowledge: true,
            applied: applied.clone(),
         },
      )
      .unwrap();
      assert_eq!(
         hub.handle_decoded_frame(&notice).unwrap(),
         vec![FIXTURE_STATEFUL_MEMBER_RETIRED_ACK_FRAME.to_vec()]
      );
      assert_eq!(*applied.borrow(), vec![retirement]);
      assert!(hub
         .handle_decoded_frame(&MessageFrame {
            topic: ContainerTopic::StatefulMemberRetired,
            payload: rejects[2].clone(),
         })
         .is_err());
      assert_eq!(applied.borrow().len(), 1);

      // Returning false emits nothing; the explicit acknowledgement queues it.
      let applied = Rc::new(RefCell::new(Vec::new()));
      let mut hub = NeuronHub::new_borrowed_transport(
         parameters,
         RetirementDispatch {
            acknowledge: false,
            applied: applied.clone(),
         },
      )
      .unwrap();
      assert!(hub.handle_decoded_frame(&notice).unwrap().is_empty());
      assert_eq!(*applied.borrow(), vec![retirement]);
      hub.queue_stateful_member_retired_ack(&applied.borrow()[0]).unwrap();
      assert_eq!(
         hub.drain_outbound_bytes().unwrap(),
         vec![FIXTURE_STATEFUL_MEMBER_RETIRED_ACK_FRAME.to_vec()]
      );
      assert!(hub.queue_stateful_member_retired_ack(&invalid).is_err());
      assert!(hub.drain_outbound().is_empty());
   }

   #[test]
   fn credential_delta_roundtrip()
   {
      let mut metadata = BTreeMap::new();
      metadata.insert("scope".into(), "sms".into());

      let delta = CredentialDelta {
         bundle_generation: 7,
         updated_tls: vec![TlsIdentity {
            name: "container.internal".into(),
            generation: 3,
            not_before_ms: 11,
            not_after_ms: 22,
            cert_pem: "cert".into(),
            key_pem: "key".into(),
            chain_pem: "chain".into(),
            dns_sans: vec!["a.internal".into()],
            ip_sans: vec![IpAddress {
               bytes: [0xAA; 16],
               is_ipv6: true,
            }],
            tags: vec!["inbound".into()],
         }],
         removed_tls_names: vec!["old.internal".into()],
         updated_api: vec![ApiCredential {
            name: "telnyx_bearer".into(),
            provider: "telnyx".into(),
            generation: 4,
            expires_at_ms: 33,
            active_from_ms: 44,
            sunset_at_ms: 55,
            material: "secret".into(),
            metadata,
         }],
         removed_api_names: vec!["legacy_token".into()],
         updated_resumption_snapshots: Vec::new(),
         removed_resumption_wormhole_names: Vec::new(),
         reason: "rotation".into(),
      };

      let encoded = delta.encode().unwrap();
      let decoded = CredentialDelta::decode(&encoded).unwrap();
      assert_eq!(decoded, delta);
   }

   fn canonical_container_parameters() -> ContainerParameters
   {
      ContainerParameters {
         uuid: U128 { bytes: ascending(0x80) },
         memory_mb: 512,
         storage_mb: 1024,
         logical_cores: 2,
         isolated_child_cgroups: vec![7],
         background_child_cgroup: 8,
         neuron_fd: 3,
         low_cpu: 4,
         high_cpu: 5,
         application_name: "Inventory".into(),
         own_roles: 0x16,
         shard_group: 2,
         shard_groups: 4,
         own_services: vec![
            OwnService {
               role: ServiceRole::Clients,
               shard_group: 2,
               port: 3210,
            },
            OwnService {
               role: ServiceRole::Siblings,
               shard_group: 2,
               port: 3211,
            },
         ],
         subscription_pairings: vec![canonical_subscription()],
         advertisement_pairings: vec![canonical_advertisement()],
         private6: IpPrefix {
            address: IpAddress {
               bytes: [0xfd, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
               is_ipv6: true,
            },
            cidr: 64,
         },
         just_crashed: false,
         datacenter_unique_tag: 23,
         flags: vec![44, 55, 66],
         credential_bundle: Some(CredentialBundle::decode(FIXTURE_CREDENTIAL_BUNDLE).unwrap()),
         deployment_id: CANONICAL_DEPLOYMENT_ID,
         task_attempt_number: 1,
      }
   }

   // `PRDPAR03` written out field by field from the spec (9.2), apart from
   // the encoder under test, with the fixture's credential bundle or none.
   fn spec_container_parameters_with(bundle: bool) -> Vec<u8>
   {
      let mut bytes = b"PRDPAR03".to_vec();
      bytes.extend_from_slice(&ascending(0x80));
      bytes.extend_from_slice(&512u32.to_le_bytes());
      bytes.extend_from_slice(&1024u32.to_le_bytes());
      bytes.extend_from_slice(&2u16.to_le_bytes());
      bytes.push(1);
      bytes.extend_from_slice(&7i32.to_le_bytes());
      for value in [8i32, 3, 4, 5]
      {
         bytes.extend_from_slice(&value.to_le_bytes());
      }
      bytes.push(9);
      bytes.extend_from_slice(b"Inventory");
      bytes.push(0x16);
      bytes.extend_from_slice(&2u32.to_le_bytes());
      bytes.extend_from_slice(&4u32.to_le_bytes());
      bytes.extend_from_slice(&2u32.to_le_bytes());
      for (role, port) in [(1u8, 3210u16), (2, 3211)]
      {
         bytes.push(role);
         bytes.extend_from_slice(&2u32.to_le_bytes());
         bytes.extend_from_slice(&port.to_le_bytes());
      }
      bytes.extend_from_slice(&1u32.to_le_bytes());
      bytes.extend_from_slice(&spec_pairing_payload(1, 2, 2, b"Inventory")[2..]);
      bytes.extend_from_slice(&1u32.to_le_bytes());
      bytes.extend_from_slice(&spec_pairing_payload(1, 2, NO_SHARD_GROUP, b"Gateway")[2..]);
      bytes.extend_from_slice(&[0xfd, 0x42]);
      bytes.extend_from_slice(&[0; 14]);
      bytes.extend_from_slice(&[1, 64, 0, 23]);
      bytes.extend_from_slice(&3u32.to_le_bytes());
      for flag in [44u64, 55, 66]
      {
         bytes.extend_from_slice(&flag.to_le_bytes());
      }
      bytes.push(u8::from(bundle));
      if bundle
      {
         bytes.extend_from_slice(&FIXTURE_CREDENTIAL_BUNDLE[8..]);
      }
      bytes.extend_from_slice(&CANONICAL_DEPLOYMENT_ID.to_le_bytes());
      bytes.extend_from_slice(&1u32.to_le_bytes());
      bytes
   }

   fn spec_container_parameters() -> Vec<u8>
   {
      spec_container_parameters_with(true)
   }

   #[test]
   fn container_parameters_match_the_spec_and_fixture()
   {
      let spec = spec_container_parameters();
      let parameters = canonical_container_parameters();
      assert_eq!(ContainerParameters::decode(&spec).unwrap(), parameters);
      assert_eq!(FIXTURE_CONTAINER_PARAMETERS, spec.as_slice());
      // The bundle's metadata map re-encodes in key order, not the fixture's
      // insertion order, so the encoder is compared without it.
      let unbundled = ContainerParameters {
         credential_bundle: None,
         ..parameters
      };
      assert_eq!(unbundled.encode().unwrap(), spec_container_parameters_with(false));
      assert_eq!(ContainerParameters::decode(&spec_container_parameters_with(false)).unwrap(), unbundled);

      let decoded = ContainerParameters::decode(FIXTURE_CONTAINER_PARAMETERS).unwrap();
      assert_eq!(decoded.application_name, "Inventory");
      assert!(decoded.holds_role(ServiceRole::Clients));
      assert!(decoded.holds_role(ServiceRole::Siblings));
      assert!(!decoded.holds_role(ServiceRole::Cousins));
      assert!(decoded.holds_role(ServiceRole::Seeding));
      assert!(!decoded.holds_role(ServiceRole::Sharding));
      assert_eq!(decoded.subscription_pairings[0].peer_application_name, "Inventory");
      assert!(decoded.subscription_pairings[0].activate);
      assert_eq!(decoded.advertisement_pairings[0].peer_application_name, "Gateway");
      assert_eq!(decoded.advertisement_pairings[0].peer_shard_group, NO_SHARD_GROUP);
      assert_eq!(decoded.isolated_child_cgroups, vec![7]);
      assert_eq!(decoded.background_child_cgroup, 8);
      assert_eq!(decoded.deployment_id, CANONICAL_DEPLOYMENT_ID);
      assert_eq!(decoded.task_attempt_number, 1);
      let bundle = decoded.credential_bundle.unwrap();
      assert_eq!(bundle.bundle_generation, 101);
      assert_eq!(bundle.tls_resumption_snapshots.len(), 1);
   }

   #[test]
   fn container_parameters_roundtrip()
   {
      let mut parameters = canonical_container_parameters();
      parameters.isolated_child_cgroups = vec![17, 18];
      parameters.own_roles = ServiceRole::Sharding.bit() | ServiceRole::Cousins.bit();
      parameters.own_services.clear();
      parameters.subscription_pairings[0].role = ServiceRole::Sharding;
      parameters.subscription_pairings[0].peer_shard_group = 1;
      parameters.just_crashed = true;
      parameters.credential_bundle = None;

      let encoded = parameters.encode().unwrap();
      assert_eq!(ContainerParameters::decode(&encoded).unwrap(), parameters);
   }

   #[test]
   fn compact_startup_magic()
   {
      assert_eq!(SDK_VERSION, "1.0.0");
      assert_eq!(WIRE_SERIES, "WIRE_V2");
      assert_eq!(WIRE_PROTOCOL_VERSION, 5);
      let params = ContainerParameters {
         application_name: "Inventory".into(),
         shard_group: NO_SHARD_GROUP,
         task_attempt_number: 1,
         ..Default::default()
      };
      let mut bytes = params.encode().unwrap();
      assert_eq!(&bytes[..8], b"PRDPAR03");
      assert_eq!(ContainerParameters::decode(&bytes).unwrap(), params);
      for magic in [b"PRDPAR01", b"PRDPAR02", b"PRDPBF02", b"PRDPBF03"]
      {
         bytes[..8].copy_from_slice(magic);
         assert!(ContainerParameters::decode(&bytes).is_err(), "accepted {magic:?}");
      }
   }

   #[test]
   fn container_parameters_reject_malformed_startup()
   {
      let spec = spec_container_parameters();
      // Offsets into the canonical bytes: the background child cgroup, the
      // name length, the first name byte, own_roles and the first own
      // service's role.
      const BACKGROUND_CHILD: usize = 8 + 16 + 4 + 4 + 2 + 1 + 4;
      const NAME_LENGTH: usize = BACKGROUND_CHILD + 4 + 12;
      const OWN_ROLES: usize = NAME_LENGTH + 1 + 9;
      const FIRST_OWN_SERVICE_ROLE: usize = OWN_ROLES + 1 + 4 + 4 + 4;
      assert_eq!(&spec[NAME_LENGTH + 1..OWN_ROLES], b"Inventory");
      let mutated = |offset: usize, value: u8| -> Vec<u8> {
         let mut bytes = spec.clone();
         bytes[offset] = value;
         bytes
      };

      let mut long = spec.clone();
      long.push(0);
      let rejects = [
         long,
         spec[..spec.len() - 1].to_vec(),
         // The tail (deployment, attempt) is required.
         spec[..spec.len() - 12].to_vec(),
         mutated(BACKGROUND_CHILD, 2),
         mutated(NAME_LENGTH, 0),
         mutated(NAME_LENGTH + 1, b' '),
         mutated(OWN_ROLES, 0x16 | 0x01),
         mutated(OWN_ROLES, 0x16 | 0x40),
         mutated(OWN_ROLES, 0x16 | 0x80),
         mutated(FIRST_OWN_SERVICE_ROLE, 0),
         mutated(FIRST_OWN_SERVICE_ROLE, 6),
      ];
      for bad in &rejects
      {
         assert!(ContainerParameters::decode(bad).is_err());
      }

      let mut unnamed = canonical_container_parameters();
      unnamed.application_name.clear();
      assert!(unnamed.encode().is_err());
      let mut bad_roles = canonical_container_parameters();
      bad_roles.own_roles = 0x01;
      assert!(bad_roles.encode().is_err());
   }

   #[test]
   fn frame_roundtrip()
   {
      let payload = vec![1u8, 2, 3, 4, 5];
      let encoded = build_message_frame(ContainerTopic::Message, &payload).unwrap();

      let mut cursor = io::Cursor::new(encoded.clone());
      let frame = read_frame(&mut cursor).unwrap().unwrap();
      assert_eq!(frame.topic, ContainerTopic::Message);
      assert_eq!(frame.payload, payload);

      let header =
         FrameHeader::decode(encoded[0..FRAME_HEADER_SIZE].try_into().unwrap()).unwrap();
      assert_eq!(header.topic, ContainerTopic::Message);
      assert_eq!(header.header_size as usize, FRAME_HEADER_SIZE);
      assert_eq!(usize::try_from(header.size).unwrap() % FRAME_ALIGNMENT, 0);
   }

   #[test]
   fn ping_response_frame_is_empty_ping()
   {
      let parameters = ContainerParameters {
         neuron_fd: -1,
         ..ContainerParameters::default()
      };

      assert!(NeuronHub::new(parameters, NoopDispatch).is_err());
   }

   #[test]
   fn fixture_credential_bundle_decode()
   {
      let bundle = CredentialBundle::decode(FIXTURE_CREDENTIAL_BUNDLE).unwrap();
      assert_eq!(bundle.bundle_generation, 101);
      assert_eq!(bundle.tls_identities.len(), 1);
      assert_eq!(bundle.tls_identities[0].name, "demo-cert");
      assert_eq!(
         bundle.api_credentials[0].metadata.get("scope").unwrap(),
         "demo"
      );
      assert_eq!(bundle.tls_resumption_snapshots.len(), 1);
      assert_eq!(bundle.tls_resumption_snapshots[0].generation, 103);
      assert_eq!(
         bundle.tls_resumption_snapshots[0].wormhole_name,
         "public-api-quic"
      );
      assert_eq!(bundle.tls_resumption_snapshots[0].key_ring.len(), 1);
   }

   #[test]
   fn fixture_credential_delta_decode()
   {
      let delta = CredentialDelta::decode(FIXTURE_CREDENTIAL_DELTA).unwrap();
      assert_eq!(delta.bundle_generation, 102);
      assert_eq!(delta.removed_tls_names, vec!["legacy-cert"]);
      assert_eq!(delta.removed_api_names, vec!["legacy-token"]);
      assert_eq!(delta.reason, "fixture-rotation");
      assert_eq!(delta.updated_resumption_snapshots.len(), 1);
      assert_eq!(delta.updated_resumption_snapshots[0].generation, 104);
      assert_eq!(
         delta.removed_resumption_wormhole_names,
         vec!["legacy-public-api-quic"]
      );
   }

   #[test]
   fn fixture_frames_parse()
   {
      let frame = read_frame(&mut Cursor::new(FIXTURE_RESOURCE_DELTA_REQUEST_DEDICATED_FRAME))
         .unwrap()
         .unwrap();
      assert_eq!(frame.topic, ContainerTopic::ResourceDelta);
      assert_eq!(frame.payload, FIXTURE_RESOURCE_DELTA_REQUEST_DEDICATED);

      let frame = read_frame(&mut Cursor::new(FIXTURE_STATISTICS_FRAME))
         .unwrap()
         .unwrap();
      assert_eq!(frame.topic, ContainerTopic::Statistics);
      assert_eq!(frame.payload.len(), 32);
      assert_eq!(
         u64::from_le_bytes(frame.payload[0..8].try_into().unwrap()),
         1
      );
      assert_eq!(
         u64::from_le_bytes(frame.payload[8..16].try_into().unwrap()),
         2
      );
      assert_eq!(
         u64::from_le_bytes(frame.payload[16..24].try_into().unwrap()),
         3
      );
      assert_eq!(
         u64::from_le_bytes(frame.payload[24..32].try_into().unwrap()),
         4
      );
      assert_eq!(
         build_ready_frame(&ResizeAdoptionDeclaration::default()).unwrap(),
         FIXTURE_HEALTHY_UNDECLARED_FRAME
      );
      assert_eq!(
         build_ready_frame(&ResizeAdoptionDeclaration {
            acknowledges_resize: true,
            adoption_timeout_seconds: 45,
         })
         .unwrap(),
         FIXTURE_HEALTHY_DECLARED_FRAME
      );
      assert_eq!(
         build_statistics_frame(&[
            MetricPair { key: 1, value: 2 },
            MetricPair { key: 3, value: 4 },
         ])
         .unwrap(),
         FIXTURE_STATISTICS_FRAME
      );
      assert_eq!(
         build_credentials_refresh_ack_frame().unwrap(),
         FIXTURE_CREDENTIALS_REFRESH_ACK_FRAME
      );

      let runtime_ready = read_frame(&mut Cursor::new(build_runtime_ready_frame().unwrap()))
         .unwrap()
         .unwrap();
      assert_eq!(runtime_ready.topic, ContainerTopic::RuntimeReady);
      assert!(runtime_ready.payload.is_empty());
   }

   #[test]
   fn frame_decoder_and_handle_message_frame()
   {
      let parameters = ContainerParameters::decode(FIXTURE_CONTAINER_PARAMETERS).unwrap();
      let mut hub = NeuronHub::new_borrowed_transport(parameters, NoopDispatch).unwrap();
      let ping = build_message_frame(ContainerTopic::Ping, &[]).unwrap();
      let mut decoder = FrameDecoder::default();

      assert!(decoder.feed(&ping[..5]).unwrap().is_empty());
      let frames = decoder.feed(&ping[5..]).unwrap();
      assert_eq!(frames.len(), 1);

      let outbound = hub.handle_message_frame(&frames[0]).unwrap();
      assert_eq!(outbound.len(), 1);
      assert_eq!(outbound[0].topic, ContainerTopic::Ping);
      assert!(outbound[0].payload.is_empty());
   }

   #[test]
   fn handle_decoded_frame_encodes_ping_response()
   {
      let parameters = ContainerParameters::decode(FIXTURE_CONTAINER_PARAMETERS).unwrap();
      let mut hub = NeuronHub::new_borrowed_transport(parameters, NoopDispatch).unwrap();
      let frame = MessageFrame {
         topic: ContainerTopic::Ping,
         payload: Vec::new(),
      };

      let outbound = hub.handle_decoded_frame(&frame).unwrap();
      assert_eq!(
         outbound,
         vec![build_message_frame(ContainerTopic::Ping, &[]).unwrap()]
      );
   }

   #[test]
   fn runtime_ready_is_noop_and_wormholes_refresh_dispatches()
   {
      let parameters = ContainerParameters::decode(FIXTURE_CONTAINER_PARAMETERS).unwrap();
      let wormholes_refreshes = Rc::new(RefCell::new(Vec::new()));
      let dispatch = RecordingDispatch {
         wormholes_refreshes: wormholes_refreshes.clone(),
      };
      let mut hub = NeuronHub::new_borrowed_transport(parameters, dispatch).unwrap();

      assert!(hub
         .handle_decoded_frame(&MessageFrame {
            topic: ContainerTopic::RuntimeReady,
            payload: Vec::new(),
         })
         .unwrap()
         .is_empty());

      assert!(hub
         .handle_decoded_frame(&MessageFrame {
            topic: ContainerTopic::WormholesRefresh,
            payload: b"worm".to_vec(),
         })
         .unwrap()
         .is_empty());
      assert_eq!(*wormholes_refreshes.borrow(), vec![b"worm".to_vec()]);

      hub.queue_runtime_ready();
      assert_eq!(
         hub.drain_outbound_bytes().unwrap(),
         vec![build_runtime_ready_frame().unwrap()]
      );
   }

   #[test]
   fn handle_bytes_drains_dispatch_queued_frames()
   {
      let parameters = ContainerParameters::decode(FIXTURE_CONTAINER_PARAMETERS).unwrap();
      let mut hub = NeuronHub::new_borrowed_transport(parameters, QueueDispatch)
         .unwrap()
         .with_resize_adoption(45)
         .unwrap();
      let mut decoder = FrameDecoder::default();

      let outbound = hub
         .handle_bytes(&mut decoder, FIXTURE_RESOURCE_DELTA_REQUEST_DEDICATED_FRAME)
         .unwrap();
      assert_eq!(outbound, vec![FIXTURE_RESOURCE_DELTA_ADOPTED_FRAME.to_vec()]);
   }

   #[test]
   fn control_policy_auto_acks_and_tracks_shutdown()
   {
      let parameters = ContainerParameters::decode(FIXTURE_CONTAINER_PARAMETERS).unwrap();
      let mut hub = NeuronHub::new_borrowed_transport(parameters, DefaultDispatch)
         .unwrap()
         .with_credentials_refresh_ack();

      // No resize auto-ack: an undeclared hub sends nothing for a request.
      let resource_delta = MessageFrame {
         topic: ContainerTopic::ResourceDelta,
         payload: FIXTURE_RESOURCE_DELTA_REQUEST_DEDICATED.to_vec(),
      };
      assert!(hub.handle_decoded_frame(&resource_delta).unwrap().is_empty());

      let credentials_refresh = MessageFrame {
         topic: ContainerTopic::CredentialsRefresh,
         payload: FIXTURE_CREDENTIAL_DELTA.to_vec(),
      };
      assert_eq!(
         hub.handle_decoded_frame(&credentials_refresh).unwrap(),
         vec![FIXTURE_CREDENTIALS_REFRESH_ACK_FRAME.to_vec()],
      );

      assert!(!hub.shutdown_requested());
      assert!(hub
         .handle_decoded_frame(&MessageFrame {
            topic: ContainerTopic::Stop,
            payload: Vec::new(),
         })
         .unwrap()
         .is_empty());
      assert!(hub.shutdown_requested());
   }

   fn resource_delta_frame(payload: &[u8]) -> MessageFrame
   {
      MessageFrame {
         topic: ContainerTopic::ResourceDelta,
         payload: payload.to_vec(),
      }
   }

   fn dedicated_request() -> ResourceDelta
   {
      ResourceDelta {
         phase: ResourceDeltaPhase::Request,
         delta_id: 41,
         cpu_mode: ResourceDeltaCpuMode::Dedicated,
         logical_cores: 6,
         cpu_millis: 6000,
         memory_mb: 2048,
         storage_mb: 8192,
         low_cpu: 2,
         high_cpu: 7,
         is_downscale: false,
         grace_seconds: 45,
         reason_code: ResourceDeltaReasonCode::Unspecified,
         reason: String::new(),
      }
   }

   #[derive(Clone, Default)]
   struct ResizeDispatch
   {
      requests: Rc<RefCell<Vec<ResourceDelta>>>,
   }

   impl Dispatch for ResizeDispatch
   {
      fn begin_shutdown(&mut self, _hub: &mut NeuronHub<Self>) {}

      fn resource_delta(&mut self, _hub: &mut NeuronHub<Self>, delta: ResourceDelta)
      {
         self.requests.borrow_mut().push(delta);
      }
   }

   #[test]
   fn fixture_resource_delta_codec()
   {
      assert_eq!(ContainerTopic::ResourceDelta as u16, 8);
      assert_eq!(ContainerTopic::Healthy as u16, 6);
      // Topic 11 carried the retired resource delta ack and stays rejected.
      let mut topic11 = build_message_frame(ContainerTopic::Ping, &[]).unwrap();
      topic11[4..6].copy_from_slice(&11u16.to_le_bytes());
      assert!(parse_message_frame(&topic11).is_err());
      assert!(FrameDecoder::default().feed(&topic11).is_err());

      let request = ResourceDelta::decode_payload(FIXTURE_RESOURCE_DELTA_REQUEST_DEDICATED).unwrap();
      assert_eq!(request, dedicated_request());
      assert_eq!(FIXTURE_RESOURCE_DELTA_REQUEST_DEDICATED.len(), 37);
      let shared = ResourceDelta::decode_payload(FIXTURE_RESOURCE_DELTA_REQUEST_SHARED).unwrap();
      assert_eq!(
         (shared.delta_id, shared.cpu_mode, shared.logical_cores, shared.cpu_millis, shared.memory_mb),
         (42, ResourceDeltaCpuMode::Shared, 2, 1500, 1024)
      );
      assert_eq!(
         (shared.storage_mb, shared.low_cpu, shared.high_cpu, shared.is_downscale, shared.grace_seconds),
         (4096, 0, 0, true, 30)
      );
      let adopted = ResourceDelta::decode_payload(FIXTURE_RESOURCE_DELTA_ADOPTED).unwrap();
      assert_eq!(
         adopted,
         ResourceDelta {
            phase: ResourceDeltaPhase::Adopted,
            logical_cores: 5,
            cpu_millis: 5000,
            ..dedicated_request()
         }
      );
      let below = ResourceDelta::decode_payload(FIXTURE_RESOURCE_DELTA_REJECTED_BELOW_ALLOCATED).unwrap();
      assert_eq!(
         below,
         ResourceDelta {
            phase: ResourceDeltaPhase::Rejected,
            reason_code: ResourceDeltaReasonCode::BelowAllocated,
            reason: "storage below allocated".to_owned(),
            ..dedicated_request()
         }
      );
      for fixture in [
         FIXTURE_RESOURCE_DELTA_REQUEST_DEDICATED,
         FIXTURE_RESOURCE_DELTA_REQUEST_SHARED,
         FIXTURE_RESOURCE_DELTA_ADOPTED,
         FIXTURE_RESOURCE_DELTA_REJECTED_UNSPECIFIED,
         FIXTURE_RESOURCE_DELTA_REJECTED_RELAUNCH_REQUIRED,
         FIXTURE_RESOURCE_DELTA_REJECTED_BELOW_ALLOCATED,
         FIXTURE_RESOURCE_DELTA_DEFERRED,
      ]
      {
         assert_eq!(ResourceDelta::decode_payload(fixture).unwrap().encode_payload().unwrap(), fixture);
      }
      for (frame, payload) in [
         (FIXTURE_RESOURCE_DELTA_REQUEST_DEDICATED_FRAME, FIXTURE_RESOURCE_DELTA_REQUEST_DEDICATED),
         (FIXTURE_RESOURCE_DELTA_ADOPTED_FRAME, FIXTURE_RESOURCE_DELTA_ADOPTED),
         (FIXTURE_RESOURCE_DELTA_REJECTED_BELOW_ALLOCATED_FRAME, FIXTURE_RESOURCE_DELTA_REJECTED_BELOW_ALLOCATED),
         (FIXTURE_RESOURCE_DELTA_DEFERRED_FRAME, FIXTURE_RESOURCE_DELTA_DEFERRED),
      ]
      {
         let delta = ResourceDelta::decode_payload(payload).unwrap();
         assert_eq!(build_resource_delta_frame(&delta).unwrap(), frame);
      }
      assert_eq!(
         ResizeAdoptionDeclaration::decode_payload(FIXTURE_HEALTHY_DECLARED_PAYLOAD).unwrap(),
         ResizeAdoptionDeclaration {
            acknowledges_resize: true,
            adoption_timeout_seconds: 45,
         }
      );
      assert_eq!(
         ResizeAdoptionDeclaration::decode_payload(FIXTURE_HEALTHY_UNDECLARED_PAYLOAD).unwrap(),
         ResizeAdoptionDeclaration::default()
      );

      // Malformed requests: old version, zero delta ID, a reason code on a
      // request, a shared CPU range, an inverted dedicated range, trailing
      // and missing bytes.
      let mutated = |mutate: &dyn Fn(&mut Vec<u8>)| {
         let mut bytes = FIXTURE_RESOURCE_DELTA_REQUEST_DEDICATED.to_vec();
         mutate(&mut bytes);
         bytes
      };
      for bytes in [
         mutated(&|bytes| bytes[0] = 1),
         mutated(&|bytes| bytes[2..10].copy_from_slice(&0u64.to_le_bytes())),
         mutated(&|bytes| bytes[34] = 1),
         mutated(&|bytes| bytes[10] = 1),
         mutated(&|bytes| bytes[25..27].copy_from_slice(&9u16.to_le_bytes())),
         mutated(&|bytes| bytes.push(0)),
         mutated(&|bytes| { bytes.pop(); }),
      ]
      {
         assert!(ResourceDelta::decode_payload(&bytes).is_err());
      }
      let too_long = ResourceDelta {
         phase: ResourceDeltaPhase::Rejected,
         reason: "x".repeat(257),
         ..dedicated_request()
      };
      assert!(too_long.encode_payload().is_err());
   }

   #[test]
   fn resource_delta_adoption_answers_and_resends()
   {
      let startup = ContainerParameters::decode(FIXTURE_CONTAINER_PARAMETERS).unwrap();
      let dispatch = ResizeDispatch::default();
      let requests = dispatch.requests.clone();
      let mut hub = NeuronHub::new_borrowed_transport(startup.clone(), dispatch).unwrap();
      assert!(hub.declare_resize_adoption(0).is_err());
      assert!(hub.declare_resize_adoption(601).is_err());
      hub.declare_resize_adoption(45).unwrap();
      hub.queue_ready().unwrap();
      assert_eq!(hub.drain_outbound_bytes().unwrap(), vec![FIXTURE_HEALTHY_DECLARED_FRAME.to_vec()]);
      assert!(hub.adopt_resource_delta(41, 6, 6000, 2048, 8192).is_err());

      assert!(hub
         .handle_message_frame(&resource_delta_frame(FIXTURE_RESOURCE_DELTA_REQUEST_DEDICATED))
         .unwrap()
         .is_empty());
      assert_eq!(*requests.borrow(), vec![dedicated_request()]);
      assert_eq!(hub.parameters.memory_mb, startup.memory_mb);
      assert!(hub.adopt_resource_delta(40, 6, 6000, 2048, 8192).is_err());

      hub.reject_resource_delta(41, "not now", ResourceDeltaReasonCode::Unspecified).unwrap();
      assert_eq!(hub.drain_outbound(), vec![resource_delta_frame(FIXTURE_RESOURCE_DELTA_REJECTED_UNSPECIFIED)]);
      hub.reject_resource_delta(41, "caches sized at start", ResourceDeltaReasonCode::RelaunchRequired).unwrap();
      assert_eq!(hub.drain_outbound(), vec![resource_delta_frame(FIXTURE_RESOURCE_DELTA_REJECTED_RELAUNCH_REQUIRED)]);
      hub.reject_resource_delta(41, "storage below allocated", ResourceDeltaReasonCode::BelowAllocated).unwrap();
      assert_eq!(hub.drain_outbound_bytes().unwrap(), vec![FIXTURE_RESOURCE_DELTA_REJECTED_BELOW_ALLOCATED_FRAME.to_vec()]);
      hub.defer_resource_delta(41, "workers quiescing", ResourceDeltaReasonCode::Unspecified).unwrap();
      assert_eq!(hub.drain_outbound_bytes().unwrap(), vec![FIXTURE_RESOURCE_DELTA_DEFERRED_FRAME.to_vec()]);
      hub.adopt_resource_delta(41, 5, 5000, 2048, 8192).unwrap();
      assert_eq!(hub.drain_outbound_bytes().unwrap(), vec![FIXTURE_RESOURCE_DELTA_ADOPTED_FRAME.to_vec()]);
      assert_eq!(
         (hub.parameters.logical_cores, hub.parameters.memory_mb, hub.parameters.storage_mb, hub.parameters.low_cpu, hub.parameters.high_cpu),
         (5, 2048, 8192, 2, 7)
      );

      // A new connection: the ready frame, then the latest answer.
      hub.queue_ready().unwrap();
      assert_eq!(
         hub.drain_outbound_bytes().unwrap(),
         vec![FIXTURE_HEALTHY_DECLARED_FRAME.to_vec(), FIXTURE_RESOURCE_DELTA_ADOPTED_FRAME.to_vec()]
      );
      // The Neuron re-sends the pending request: same delta ID, same resize.
      assert_eq!(
         hub.handle_decoded_frame(&resource_delta_frame(FIXTURE_RESOURCE_DELTA_REQUEST_DEDICATED)).unwrap(),
         vec![FIXTURE_RESOURCE_DELTA_ADOPTED_FRAME.to_vec()]
      );
      assert_eq!(requests.borrow().len(), 1);
      // A reply-phase frame from the Neuron is ignored.
      assert!(hub
         .handle_message_frame(&resource_delta_frame(FIXTURE_RESOURCE_DELTA_DEFERRED))
         .unwrap()
         .is_empty());

      // A new delta ID replaces the pending one and clears the old answer.
      assert!(hub
         .handle_message_frame(&resource_delta_frame(FIXTURE_RESOURCE_DELTA_REQUEST_SHARED))
         .unwrap()
         .is_empty());
      assert_eq!(requests.borrow().len(), 2);
      assert!(hub.adopt_resource_delta(41, 5, 5000, 2048, 8192).is_err());
      hub.queue_ready().unwrap();
      assert_eq!(hub.drain_outbound_bytes().unwrap(), vec![FIXTURE_HEALTHY_DECLARED_FRAME.to_vec()]);
      hub.adopt_resource_delta(42, 2, 1500, 1024, 4096).unwrap();
      let answer = hub.drain_outbound();
      assert_eq!(answer.len(), 1);
      assert_eq!(
         ResourceDelta::decode_payload(&answer[0].payload).unwrap(),
         ResourceDelta {
            phase: ResourceDeltaPhase::Adopted,
            ..ResourceDelta::decode_payload(FIXTURE_RESOURCE_DELTA_REQUEST_SHARED).unwrap()
         }
      );
      assert_eq!((hub.parameters.logical_cores, hub.parameters.low_cpu, hub.parameters.high_cpu), (2, 2, 7));

      // Undeclared: the ready frame says so, the Neuron's step completes the
      // resize and the parameters follow the request.
      let undeclared_dispatch = ResizeDispatch::default();
      let undeclared_requests = undeclared_dispatch.requests.clone();
      let mut undeclared = NeuronHub::new_borrowed_transport(startup, undeclared_dispatch).unwrap();
      undeclared.queue_ready().unwrap();
      assert_eq!(undeclared.drain_outbound_bytes().unwrap(), vec![FIXTURE_HEALTHY_UNDECLARED_FRAME.to_vec()]);
      assert!(undeclared
         .handle_message_frame(&resource_delta_frame(FIXTURE_RESOURCE_DELTA_REQUEST_DEDICATED))
         .unwrap()
         .is_empty());
      assert_eq!(undeclared_requests.borrow().len(), 1);
      assert_eq!(
         (
            undeclared.parameters.logical_cores,
            undeclared.parameters.memory_mb,
            undeclared.parameters.storage_mb,
            undeclared.parameters.low_cpu,
            undeclared.parameters.high_cpu,
         ),
         (6, 2048, 8192, 2, 7)
      );
   }

   // Every decoded collection with its minimum encoded element size. A
   // minimal element of every collection is that many zero bytes, except a
   // role (own_services) or a pairing tail, which `minimal_element` writes.
   const LIMIT_PARAMS_COLLECTIONS: &[(&str, usize)] = &[
      ("own_services", 7),
      ("subscription_pairings", 54),
      ("advertisement_pairings", 54),
      ("flags", 8),
      ("tls_identities", 52),
      ("dns_sans", 4),
      ("ip_sans", 17),
      ("tags", 4),
      ("api_credentials", 48),
      ("metadata", 8),
      ("tls_resumption_snapshots", 16),
      ("key_ring", 73),
   ];
   const LIMIT_DELTA_COLLECTIONS: &[(&str, usize)] = &[
      ("updated_tls", 52),
      ("removed_tls_names", 4),
      ("updated_api", 48),
      ("removed_api_names", 4),
      ("updated_resumption_snapshots", 16),
      ("removed_resumption_wormhole_names", 4),
   ];

   struct LimitEncoder
   {
      out: Vec<u8>,
      collections: &'static [(&'static str, usize)],
      target: &'static str,
      count: u32,
      elements: bool,
   }

   impl LimitEncoder
   {
      fn u32(&mut self, value: u32)
      {
         self.out.extend_from_slice(&value.to_le_bytes());
      }

      fn zeros(&mut self, count: usize)
      {
         self.out.resize(self.out.len() + count, 0);
      }

      fn collection(&mut self, name: &str)
      {
         if name != self.target
         {
            self.u32(0);
            return;
         }
         self.u32(self.count);
         if self.elements
         {
            let min_bytes = self.collections.iter().find(|(n, _)| *n == name).unwrap().1;
            let mut element = vec![0u8; min_bytes];
            if name == "own_services" || name.ends_with("_pairings")
            {
               // A clients role; a pairing tail also names a one-byte peer.
               element[0] = 1;
               if min_bytes == WIRE_PAIRING_TAIL_MIN_BYTES
               {
                  element[min_bytes - 2] = 1;
                  element[min_bytes - 1] = b'A';
               }
            }
            for _ in 0..self.count
            {
               self.out.extend_from_slice(&element);
            }
         }
      }
   }

   fn encode_limit_container_parameters(target: &'static str, count: u32, elements: bool) -> Vec<u8>
   {
      let mut e = LimitEncoder { out: Vec::new(), collections: LIMIT_PARAMS_COLLECTIONS, target, count, elements };
      e.out.extend_from_slice(b"PRDPAR03");
      e.zeros(16);
      e.u32(1);
      e.u32(1);
      e.out.extend_from_slice(&1u16.to_le_bytes());
      e.out.push(0); // no isolated child cgroups
      e.u32(u32::MAX); // no background child (-1)
      e.u32(3);
      e.zeros(8);
      e.out.extend_from_slice(&[1, b'A', 0]); // name "A", no own roles
      e.u32(NO_SHARD_GROUP);
      e.u32(0);
      e.collection("own_services");
      e.collection("subscription_pairings");
      e.collection("advertisement_pairings");
      e.zeros(18 + 2); // private6 prefix, just_crashed, datacenter tag
      e.collection("flags");
      e.out.push(1); // credential bundle present
      if target == "tls_identities"
      {
         e.collection("tls_identities");
      }
      else
      {
         e.u32(1);
         e.zeros(4 + 8 + 8 + 8 + 12);
         e.collection("dns_sans");
         e.collection("ip_sans");
         e.collection("tags");
      }
      if target == "api_credentials"
      {
         e.collection("api_credentials");
      }
      else
      {
         e.u32(1);
         e.zeros(4 + 4 + 8 + 24 + 4);
         e.collection("metadata");
      }
      e.zeros(8); // bundle generation
      if target == "tls_resumption_snapshots"
      {
         e.collection("tls_resumption_snapshots");
      }
      else
      {
         e.u32(1);
         e.zeros(8 + 4);
         e.collection("key_ring");
      }
      e.zeros(8 + 4); // deployment, task attempt
      e.out
   }

   fn encode_limit_credential_delta(target: &'static str, count: u32, elements: bool) -> Vec<u8>
   {
      let mut e = LimitEncoder { out: Vec::new(), collections: LIMIT_DELTA_COLLECTIONS, target, count, elements };
      e.out.extend_from_slice(b"PRDDEL01");
      e.zeros(8);
      e.collection("updated_tls");
      e.collection("removed_tls_names");
      e.collection("updated_api");
      e.collection("removed_api_names");
      e.zeros(4); // reason
      e.collection("updated_resumption_snapshots");
      e.collection("removed_resumption_wormhole_names");
      e.out
   }

   #[test]
   fn collection_count_limits_fail_closed()
   {
      assert_eq!(MAX_WIRE_COLLECTION_ELEMENTS, 16 * 1024);
      let limit = MAX_WIRE_COLLECTION_ELEMENTS as u32;
      type Encode = fn(&'static str, u32, bool) -> Vec<u8>;
      let decode_params = |bytes: &[u8]| ContainerParameters::decode(bytes).map(|_| ());
      let decode_delta = |bytes: &[u8]| CredentialDelta::decode(bytes).map(|_| ());
      let mut cases: Vec<(&'static str, Encode, &dyn Fn(&[u8]) -> io::Result<()>)> = Vec::new();
      for (name, _) in LIMIT_PARAMS_COLLECTIONS
      {
         cases.push((name, encode_limit_container_parameters, &decode_params));
      }
      for (name, _) in LIMIT_DELTA_COLLECTIONS
      {
         cases.push((name, encode_limit_credential_delta, &decode_delta));
      }

      for (name, encode, decode) in cases
      {
         // Exactly at the limit with every element present still decodes.
         assert!(decode(&encode(name, limit, true)).is_ok(), "{name} at limit");
         // One past the limit is rejected even though every element is present.
         assert!(decode(&encode(name, limit + 1, true)).is_err(), "{name} over limit");
         // Counts the remaining bytes cannot encode are rejected up front.
         assert!(decode(&encode(name, limit, false)).is_err(), "{name} past remaining bytes");
         assert!(decode(&encode(name, u32::MAX, false)).is_err(), "{name} u32 max count");
      }

      let params =
         ContainerParameters::decode(&encode_limit_container_parameters("flags", limit, true)).unwrap();
      assert_eq!(params.flags.len(), MAX_WIRE_COLLECTION_ELEMENTS);
      assert!(params.credential_bundle.unwrap().tls_resumption_snapshots[0].key_ring.is_empty());

      // The collection reader itself rejects before allocating.
      let huge = u32::MAX.to_le_bytes();
      let mut reader = Reader::new(&huge);
      assert!(decode_vec(&mut reader, WIRE_FLAG_MIN_BYTES, |inner| inner.u64()).is_err());
   }

   fn oversized_frame_header() -> [u8; FRAME_HEADER_SIZE]
   {
      let mut header = [0u8; FRAME_HEADER_SIZE];
      header[0..4].copy_from_slice(&(MAX_MESSAGE_FRAME_BYTES as u32 + 16).to_le_bytes());
      header[4..6].copy_from_slice(&(ContainerTopic::Message as u16).to_le_bytes());
      header[7] = FRAME_HEADER_SIZE as u8;
      header
   }

   #[test]
   fn frame_size_limit_fails_closed()
   {
      assert_eq!(MAX_MESSAGE_FRAME_BYTES, 256 * 1024 * 1024);
      let header = oversized_frame_header();

      // The streaming decoder rejects the header instead of waiting to buffer 256 MiB.
      assert!(FrameDecoder::default().feed(&header).is_err());
      let mut split = FrameDecoder::default();
      assert!(split.feed(&header[..5]).unwrap().is_empty());
      assert!(split.feed(&header[5..]).is_err());

      // Blocking reads reject the header before allocating the body: a reader
      // that tried to read the body would report UnexpectedEof instead.
      let error = read_frame(&mut Cursor::new(header.to_vec())).unwrap_err();
      assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");

      // Valid frames, including back-to-back frames in one chunk, still decode.
      let message = build_message_frame(ContainerTopic::Message, b"hello").unwrap();
      let ping = build_message_frame(ContainerTopic::Ping, &[]).unwrap();
      let stream = [message.clone(), ping, message.clone()].concat();
      let frames = FrameDecoder::default().feed(&stream).unwrap();
      assert_eq!(frames.len(), 3);
      assert_eq!(frames[0].topic, ContainerTopic::Message);
      assert_eq!(frames[0].payload, b"hello");
      assert_eq!(frames[1].topic, ContainerTopic::Ping);
      let read = read_frame(&mut Cursor::new(message)).unwrap().unwrap();
      assert_eq!(read.payload, b"hello");
   }
}
