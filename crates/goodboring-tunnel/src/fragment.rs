use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

const MAX_FLOWS: usize = 32;
const MAX_FRAGMENTS_PER_FLOW: usize = 64;
const MAX_BUFFERED_BYTES: usize = 2 * 1024 * 1024;
const FRAGMENT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_IP_PACKET: usize = 65_535;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Key {
    V4 {
        source: [u8; 4],
        destination: [u8; 4],
        identification: u16,
        protocol: u8,
    },
    V6 {
        source: [u8; 16],
        destination: [u8; 16],
        identification: u32,
        next_header: u8,
        previous_next_offset: usize,
    },
}

#[derive(Debug)]
struct Entry {
    first_header: Option<Vec<u8>>,
    fragments: BTreeMap<usize, Vec<u8>>,
    final_payload_end: Option<usize>,
    last_seen: Instant,
}

impl Entry {
    fn new(now: Instant) -> Self {
        Self {
            first_header: None,
            fragments: BTreeMap::new(),
            final_payload_end: None,
            last_seen: now,
        }
    }

    fn bytes(&self) -> usize {
        self.fragments.values().map(Vec::len).sum::<usize>()
            + self.first_header.as_ref().map_or(0, Vec::len)
    }
}

/// Bounded IP reassembly performed before any protocol allow decision.
/// Overlapping, conflicting, excessive, and stale fragments fail closed.
#[derive(Debug, Default)]
pub(crate) struct FragmentReassembler {
    entries: HashMap<Key, Entry>,
    buffered_bytes: usize,
}

impl FragmentReassembler {
    pub(crate) fn push(&mut self, packet: Vec<u8>) -> Result<Option<Vec<u8>>, String> {
        self.push_at(packet, Instant::now())
    }

    fn push_at(&mut self, packet: Vec<u8>, now: Instant) -> Result<Option<Vec<u8>>, String> {
        self.purge_expired(now);
        match packet.first().map(|byte| byte >> 4) {
            Some(4) => self.push_v4(packet, now),
            Some(6) => self.push_v6(packet, now),
            _ => Err("invalid IP version".to_owned()),
        }
    }

    fn push_v4(&mut self, packet: Vec<u8>, now: Instant) -> Result<Option<Vec<u8>>, String> {
        if packet.len() < 20 {
            return Err("short IPv4 packet".to_owned());
        }
        let header_len = ((packet[0] & 0x0f) as usize) * 4;
        if header_len < 20 || header_len > packet.len() {
            return Err("invalid IPv4 header length".to_owned());
        }
        let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
        if total_len != packet.len() || total_len < header_len {
            return Err("IPv4 total length mismatch".to_owned());
        }
        let fragment_field = u16::from_be_bytes([packet[6], packet[7]]);
        let more = fragment_field & 0x2000 != 0;
        let offset = (fragment_field as usize & 0x1fff) * 8;
        if fragment_field & 0x8000 != 0 || (fragment_field & 0x4000 != 0 && (more || offset != 0)) {
            return Err("invalid IPv4 fragment flags".to_owned());
        }
        if !more && offset == 0 {
            return Ok(Some(packet));
        }
        let key = Key::V4 {
            source: packet[12..16].try_into().unwrap(),
            destination: packet[16..20].try_into().unwrap(),
            identification: u16::from_be_bytes([packet[4], packet[5]]),
            protocol: packet[9],
        };
        self.add(
            key,
            packet[..header_len].to_vec(),
            offset,
            packet[header_len..].to_vec(),
            more,
            now,
        )
    }

    fn push_v6(&mut self, packet: Vec<u8>, now: Instant) -> Result<Option<Vec<u8>>, String> {
        if packet.len() < 40 {
            return Err("short IPv6 packet".to_owned());
        }
        let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
        if payload_len + 40 != packet.len() {
            return Err("IPv6 payload length mismatch".to_owned());
        }

        let mut next_header = packet[6];
        let mut previous_next_offset = 6usize;
        let mut cursor = 40usize;
        loop {
            match next_header {
                44 => {
                    if packet.len() < cursor + 8 {
                        return Err("short IPv6 fragment header".to_owned());
                    }
                    let fragment_field =
                        u16::from_be_bytes([packet[cursor + 2], packet[cursor + 3]]);
                    let offset = (fragment_field & 0xfff8) as usize;
                    let more = fragment_field & 1 != 0;
                    let key = Key::V6 {
                        source: packet[8..24].try_into().unwrap(),
                        destination: packet[24..40].try_into().unwrap(),
                        identification: u32::from_be_bytes(
                            packet[cursor + 4..cursor + 8].try_into().unwrap(),
                        ),
                        next_header: packet[cursor],
                        previous_next_offset,
                    };
                    return self.add(
                        key,
                        packet[..cursor].to_vec(),
                        offset,
                        packet[cursor + 8..].to_vec(),
                        more,
                        now,
                    );
                }
                0 | 43 | 60 => {
                    if packet.len() < cursor + 2 {
                        return Err("short IPv6 extension header".to_owned());
                    }
                    let length = (packet[cursor + 1] as usize + 1) * 8;
                    if length < 8 || cursor + length > packet.len() {
                        return Err("invalid IPv6 extension length".to_owned());
                    }
                    next_header = packet[cursor];
                    previous_next_offset = cursor;
                    cursor += length;
                }
                51 => {
                    if packet.len() < cursor + 2 {
                        return Err("short IPv6 AH header".to_owned());
                    }
                    let length = (packet[cursor + 1] as usize + 2) * 4;
                    if length < 8 || cursor + length > packet.len() {
                        return Err("invalid IPv6 AH length".to_owned());
                    }
                    next_header = packet[cursor];
                    previous_next_offset = cursor;
                    cursor += length;
                }
                _ => return Ok(Some(packet)),
            }
        }
    }

    fn add(
        &mut self,
        key: Key,
        header: Vec<u8>,
        offset: usize,
        payload: Vec<u8>,
        more: bool,
        now: Instant,
    ) -> Result<Option<Vec<u8>>, String> {
        let result = self.add_inner(key, header, offset, payload, more, now);
        self.buffered_bytes = self.entries.values().map(Entry::bytes).sum();
        result
    }

    fn add_inner(
        &mut self,
        key: Key,
        header: Vec<u8>,
        offset: usize,
        payload: Vec<u8>,
        more: bool,
        now: Instant,
    ) -> Result<Option<Vec<u8>>, String> {
        let end = offset
            .checked_add(payload.len())
            .ok_or_else(|| "fragment length overflow".to_owned())?;
        if payload.is_empty() || end + header.len() > MAX_IP_PACKET {
            return Err("empty or oversized fragment".to_owned());
        }
        let is_new = !self.entries.contains_key(&key);
        if is_new && self.entries.len() >= MAX_FLOWS {
            return Err("fragment flow limit reached".to_owned());
        }
        if self.buffered_bytes + header.len() + payload.len() > MAX_BUFFERED_BYTES {
            return Err("fragment memory limit reached".to_owned());
        }
        let mut entry = self.entries.remove(&key).unwrap_or_else(|| Entry::new(now));
        entry.last_seen = now;
        if entry.fragments.len() >= MAX_FRAGMENTS_PER_FLOW && !entry.fragments.contains_key(&offset)
        {
            return Err("fragment count limit reached".to_owned());
        }
        if offset == 0 {
            if let Some(existing) = &entry.first_header {
                if existing != &header {
                    return Err("conflicting first fragments".to_owned());
                }
            } else {
                entry.first_header = Some(header);
            }
        }
        if let Some(existing) = entry.fragments.get(&offset) {
            if existing == &payload {
                self.insert_entry(key, entry);
                return Ok(None);
            }
            return Err("conflicting duplicate fragments".to_owned());
        }
        for (existing_offset, existing) in &entry.fragments {
            let existing_end = *existing_offset + existing.len();
            if offset < existing_end && *existing_offset < end {
                return Err("overlapping fragments".to_owned());
            }
        }
        if entry
            .final_payload_end
            .is_some_and(|final_end| end > final_end)
        {
            return Err("fragment exceeds final payload".to_owned());
        }
        if !more {
            if let Some(existing_end) = entry.final_payload_end
                && existing_end != end
            {
                return Err("conflicting final fragments".to_owned());
            }
            entry.final_payload_end = Some(end);
        }
        entry.fragments.insert(offset, payload);
        if let Some(packet) = reassemble(&key, &entry)? {
            return Ok(Some(packet));
        }
        self.insert_entry(key, entry);
        Ok(None)
    }

    fn insert_entry(&mut self, key: Key, entry: Entry) {
        self.entries.insert(key, entry);
    }

    fn purge_expired(&mut self, now: Instant) {
        self.entries
            .retain(|_, entry| now.saturating_duration_since(entry.last_seen) <= FRAGMENT_TIMEOUT);
        self.buffered_bytes = self.entries.values().map(Entry::bytes).sum();
    }
}

fn reassemble(key: &Key, entry: &Entry) -> Result<Option<Vec<u8>>, String> {
    let Some(final_end) = entry.final_payload_end else {
        return Ok(None);
    };
    let Some(header) = &entry.first_header else {
        return Ok(None);
    };
    let mut payload = Vec::with_capacity(final_end);
    let mut expected = 0usize;
    for (offset, fragment) in &entry.fragments {
        if *offset != expected {
            return Ok(None);
        }
        payload.extend_from_slice(fragment);
        expected += fragment.len();
    }
    if expected != final_end {
        return Ok(None);
    }

    let mut packet = header.clone();
    match key {
        Key::V4 { .. } => {
            let total_len = header.len() + payload.len();
            packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            packet[6..8].copy_from_slice(&0u16.to_be_bytes());
            packet[10..12].fill(0);
            let checksum = checksum(&packet[..header.len()]);
            packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        }
        Key::V6 {
            next_header,
            previous_next_offset,
            ..
        } => {
            let payload_len = packet.len() + payload.len() - 40;
            packet[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
            packet[*previous_next_offset] = *next_header;
        }
    }
    packet.extend_from_slice(&payload);
    Ok(Some(packet))
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, remainder) = bytes.as_chunks::<2>();
    for chunk in chunks {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    if let Some(byte) = remainder.first() {
        sum += (*byte as u32) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_fragment(identification: u16, offset: usize, more: bool, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        packet[4..6].copy_from_slice(&identification.to_be_bytes());
        let field = if more { 0x2000 } else { 0 } | ((offset / 8) as u16);
        packet[6..8].copy_from_slice(&field.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[198, 18, 0, 2]);
        packet[16..20].copy_from_slice(&[93, 184, 216, 34]);
        let checksum = checksum(&packet);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        packet.extend_from_slice(payload);
        packet
    }

    #[test]
    fn ipv4_fragments_reassemble_out_of_order() {
        let payload: Vec<u8> = (0..1600).map(|value| (value % 251) as u8).collect();
        let mut reassembler = FragmentReassembler::default();
        let second = ipv4_fragment(7, 800, false, &payload[800..]);
        let first = ipv4_fragment(7, 0, true, &payload[..800]);
        assert!(reassembler.push(second).unwrap().is_none());
        let packet = reassembler.push(first).unwrap().unwrap();
        assert_eq!(&packet[20..], payload);
        assert_eq!(
            u16::from_be_bytes([packet[2], packet[3]]) as usize,
            20 + 1600
        );
        assert_eq!(u16::from_be_bytes([packet[6], packet[7]]), 0);
        assert_eq!(checksum(&packet[..20]), 0);
    }

    #[test]
    fn overlapping_fragments_fail_closed() {
        let payload = [7u8; 800];
        let mut reassembler = FragmentReassembler::default();
        assert!(
            reassembler
                .push(ipv4_fragment(9, 0, true, &payload))
                .unwrap()
                .is_none()
        );
        assert!(
            reassembler
                .push(ipv4_fragment(9, 400, false, &payload))
                .is_err()
        );
    }

    #[test]
    fn stale_fragments_are_expired() {
        let start = Instant::now();
        let payload = [1u8; 800];
        let mut reassembler = FragmentReassembler::default();
        assert!(
            reassembler
                .push_at(ipv4_fragment(3, 0, true, &payload), start)
                .unwrap()
                .is_none()
        );
        assert_eq!(reassembler.entries.len(), 1);
        let unrelated = ipv4_fragment(4, 0, false, &[2]);
        assert!(
            reassembler
                .push_at(unrelated, start + FRAGMENT_TIMEOUT + Duration::from_secs(1))
                .unwrap()
                .is_some()
        );
        assert_eq!(reassembler.entries.len(), 0);
    }

    #[test]
    fn ipv6_fragment_behind_extension_reassembles() {
        let payload: Vec<u8> = (0..800).map(|value| (value % 239) as u8).collect();
        let make = |offset: usize, more: bool| {
            let mut packet = vec![0u8; 56];
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&((16 + payload.len() / 2) as u16).to_be_bytes());
            packet[6] = 0; // hop-by-hop
            packet[40] = 44; // next: fragment
            packet[41] = 0; // 8-byte hop-by-hop header
            packet[48] = 17; // fragmented next: UDP
            let field = ((offset / 8) as u16) << 3 | u16::from(more);
            packet[50..52].copy_from_slice(&field.to_be_bytes());
            packet[52..56].copy_from_slice(&42u32.to_be_bytes());
            packet.extend_from_slice(if offset == 0 {
                &payload[..payload.len() / 2]
            } else {
                &payload[payload.len() / 2..]
            });
            let packet_payload_len = packet.len() - 40;
            packet[4..6].copy_from_slice(&(packet_payload_len as u16).to_be_bytes());
            packet
        };
        let mut reassembler = FragmentReassembler::default();
        assert!(reassembler.push(make(0, true)).unwrap().is_none());
        let packet = reassembler.push(make(400, false)).unwrap().unwrap();
        assert_eq!(&packet[48..], payload);
        assert_eq!(packet[40], 17);
    }

    #[test]
    fn non_fragmented_ipv6_passes_without_copying_rules() {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x60;
        packet[6] = 17;
        let mut reassembler = FragmentReassembler::default();
        assert_eq!(reassembler.push(packet.clone()).unwrap(), Some(packet));
    }
}
