// SPDX-License-Identifier: GPL-2.0-or-later
//! How the routing table's contacts spread over the ID space
//! (`ContactDistribution.h`): a count per bin of the twelve most
//! significant ID bits, those verified among them, and the subnets the
//! table holds, for a GUI's histogram (`EC_TAG_STATS_KAD_DISTRIBUTION`).

/// `ContactDistribution::BinCount`.
pub const BIN_COUNT: usize = 4096;

/// `ContactDistribution`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Distribution {
    pub contacts: Vec<u32>,
    pub verified: Vec<u32>,
    pub subnets: u32,
    /// The most significant word of our Kad ID, when known.
    pub local_id: Option<u32>,
}

impl Default for Distribution {
    fn default() -> Self {
        Distribution {
            contacts: vec![0; BIN_COUNT],
            verified: vec![0; BIN_COUNT],
            subnets: 0,
            local_id: None,
        }
    }
}

impl Distribution {
    /// `ContactDistributionBuilder::Add`: a contact by the most
    /// significant word of its ID.
    pub fn add(&mut self, id_word: u32, verified: bool) {
        let bin = (id_word >> 20) as usize;
        self.contacts[bin] += 1;
        if verified {
            self.verified[bin] += 1;
        }
    }

    pub fn total(&self) -> u32 {
        self.contacts.iter().sum()
    }

    /// `Encode`, EC v2: version 2, whether the local ID is known, the
    /// local ID word, the subnets, the number of bins used, then each used
    /// bin (u16) with its contacts and verified (u32); big endian.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = vec![2, u8::from(self.local_id.is_some())];
        w.extend(self.local_id.unwrap_or(0).to_be_bytes());
        w.extend(self.subnets.to_be_bytes());
        let used: Vec<usize> = (0..BIN_COUNT)
            .filter(|&i| self.contacts[i] != 0 || self.verified[i] != 0)
            .collect();
        w.extend((used.len() as u16).to_be_bytes());
        for i in used {
            w.extend((i as u16).to_be_bytes());
            w.extend(self.contacts[i].to_be_bytes());
            w.extend(self.verified[i].to_be_bytes());
        }
        w
    }

    /// `Decode`, with its checks: None for anything it would refuse.
    pub fn decode(w: &[u8]) -> Option<Distribution> {
        if w.len() < 12 || w[0] != 2 || w[1] > 1 {
            return None;
        }
        let be32 = |o: usize| u32::from_be_bytes([w[o], w[o + 1], w[o + 2], w[o + 3]]);
        let mut d = Distribution {
            local_id: (w[1] != 0).then(|| be32(2)),
            subnets: be32(6),
            ..Default::default()
        };
        let entries = usize::from(u16::from_be_bytes([w[10], w[11]]));
        if entries > BIN_COUNT || w.len() != 12 + entries * 10 {
            return None;
        }
        let mut total = 0u64;
        let mut previous = None;
        for e in 0..entries {
            let o = 12 + e * 10;
            let bin = usize::from(u16::from_be_bytes([w[o], w[o + 1]]));
            let (contacts, verified) = (be32(o + 2), be32(o + 6));
            if bin >= BIN_COUNT
                || previous.is_some_and(|p| bin <= p)
                || contacts == 0
                || verified > contacts
            {
                return None;
            }
            previous = Some(bin);
            d.contacts[bin] = contacts;
            d.verified[bin] = verified;
            total += u64::from(contacts);
        }
        (total <= u64::from(u32::MAX) && u64::from(d.subnets) <= total).then_some(d)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encoded sparse, read back the same; what `Decode` refuses refused.
    #[test]
    fn encoded_as_amule_encodes_it() {
        let mut d = Distribution::default();
        d.add(0xFFF0_0000, true);
        d.add(0x0010_0000, false);
        d.add(0x001F_FFFF, true);
        d.subnets = 2;
        d.local_id = Some(0x1234_5678);
        let w = d.encode();
        assert_eq!(
            w,
            [
                2, 1, 0x12, 0x34, 0x56, 0x78, 0, 0, 0, 2, 0, 2, // header
                0, 1, 0, 0, 0, 2, 0, 0, 0, 1, // bin 1
                0x0F, 0xFF, 0, 0, 0, 1, 0, 0, 0, 1, // bin 4095
            ]
        );
        assert_eq!(Distribution::decode(&w), Some(d.clone()));
        assert_eq!(d.total(), 3);
        // Empty: a header alone.
        let empty = Distribution::default().encode();
        assert_eq!(empty, [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        // More subnets than contacts, a truncated entry, an old version.
        let mut bad = w.clone();
        bad[9] = 9;
        assert!(Distribution::decode(&bad).is_none());
        assert!(Distribution::decode(&w[..w.len() - 1]).is_none());
        let mut old = w;
        old[0] = 1;
        assert!(Distribution::decode(&old).is_none());
    }
}
