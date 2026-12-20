// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! ISO 7811 five-bit FASC-N encoding used by the PIV CHUID object.

use super::ObjectFormatError;

const DIGITS: [u8; 10] = [1, 16, 8, 25, 4, 21, 13, 28, 2, 19];
const START: u8 = 0x1a;
const FIELD: u8 = 0x16;
const END: u8 = 0x1f;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fascn {
    pub agency: String,
    pub system: String,
    pub credential_number: String,
    pub credential_series: String,
    pub individual_credential_issue: String,
    pub person_id: String,
    /// Organizational category, 1 through 4.
    pub organization_category: u8,
    pub organization_id: String,
    /// Person or organization association, 1 through 7.
    pub association: u8,
    all_zero: bool,
}

impl Fascn {
    /// Whether this is the all-zero FASC-N sentinel from a blank CHUID.
    pub fn is_zero(&self) -> bool {
        self.all_zero && self == &Self::zero()
    }

    pub fn zero() -> Self {
        Self {
            agency: "0000".into(),
            system: "0000".into(),
            credential_number: "000000".into(),
            credential_series: "0".into(),
            individual_credential_issue: "1".into(),
            person_id: "0000000000".into(),
            organization_category: 3,
            organization_id: "0000".into(),
            association: 1,
            all_zero: true,
        }
    }

    pub fn decode(data: &[u8]) -> Result<Self, ObjectFormatError> {
        if (7..=25).contains(&data.len()) && data.iter().all(|byte| *byte == 0) {
            return Ok(Self::zero());
        }
        if !(7..=25).contains(&data.len()) {
            return Err(ObjectFormatError::InvalidData);
        }
        let mut bits = Bits::new(data);
        let mut lrc = 0u8;
        if read_symbol(&mut bits, &mut lrc)? != START {
            return Err(ObjectFormatError::InvalidData);
        }
        let agency = read_field(&mut bits, &mut lrc, 4, FIELD)?;
        let system = read_field(&mut bits, &mut lrc, 4, FIELD)?;
        let credential_number = read_field(&mut bits, &mut lrc, 6, FIELD)?;
        let credential_series = read_field(&mut bits, &mut lrc, 1, FIELD)?;
        let individual_credential_issue = read_field(&mut bits, &mut lrc, 1, FIELD)?;
        let person_id = read_digits(&mut bits, &mut lrc, 10)?;
        let category = read_digits(&mut bits, &mut lrc, 1)?;
        let organization_id = read_digits(&mut bits, &mut lrc, 4)?;
        let association = read_field(&mut bits, &mut lrc, 1, END)?;
        let organization_category = category
            .parse::<u8>()
            .map_err(|_| ObjectFormatError::InvalidData)?;
        let association = association
            .parse::<u8>()
            .map_err(|_| ObjectFormatError::InvalidData)?;
        if !(1..=4).contains(&organization_category) || !(1..=7).contains(&association) {
            return Err(ObjectFormatError::InvalidData);
        }
        let check = bits.read().ok_or(ObjectFormatError::InvalidData)?;
        if check & 0x1e != lrc
            || check.count_ones() % 2 != 1
            || bits.remaining() > 7
            || bits.trailing_nonzero()
        {
            return Err(ObjectFormatError::InvalidData);
        }
        Ok(Self {
            agency,
            system,
            credential_number,
            credential_series,
            individual_credential_issue,
            person_id,
            organization_category,
            organization_id,
            association,
            all_zero: false,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, ObjectFormatError> {
        if self.is_zero() {
            return Ok(vec![0; 25]);
        }
        if !(1..=4).contains(&self.organization_category) || !(1..=7).contains(&self.association) {
            return Err(ObjectFormatError::InvalidData);
        }
        let mut symbols = vec![START];
        write_field(&mut symbols, &self.agency, 4, Some(FIELD))?;
        write_field(&mut symbols, &self.system, 4, Some(FIELD))?;
        write_field(&mut symbols, &self.credential_number, 6, Some(FIELD))?;
        write_field(&mut symbols, &self.credential_series, 1, Some(FIELD))?;
        write_field(
            &mut symbols,
            &self.individual_credential_issue,
            1,
            Some(FIELD),
        )?;
        write_field(&mut symbols, &self.person_id, 10, None)?;
        write_field(
            &mut symbols,
            &self.organization_category.to_string(),
            1,
            None,
        )?;
        write_field(&mut symbols, &self.organization_id, 4, None)?;
        write_field(&mut symbols, &self.association.to_string(), 1, Some(END))?;
        let lrc = symbols
            .iter()
            .fold(0u8, |sum, symbol| sum ^ (symbol & 0x1e));
        let parity = u8::from(lrc.count_ones() % 2 == 0);
        symbols.push(lrc | parity);
        let mut bytes = vec![0u8; (symbols.len() * 5).div_ceil(8)];
        for (index, symbol) in symbols.into_iter().enumerate() {
            for bit in 0..5 {
                if symbol & (1 << (4 - bit)) != 0 {
                    let position = index * 5 + bit;
                    bytes[position / 8] |= 1 << (7 - position % 8);
                }
            }
        }
        Ok(bytes)
    }
}

fn write_field(
    out: &mut Vec<u8>,
    text: &str,
    limit: usize,
    terminator: Option<u8>,
) -> Result<(), ObjectFormatError> {
    if text.len() > limit || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ObjectFormatError::InvalidData);
    }
    out.extend(text.bytes().map(|byte| DIGITS[(byte - b'0') as usize]));
    if let Some(terminator) = terminator {
        out.push(terminator);
    }
    Ok(())
}

fn read_symbol(bits: &mut Bits<'_>, lrc: &mut u8) -> Result<u8, ObjectFormatError> {
    let symbol = bits.read().ok_or(ObjectFormatError::InvalidData)?;
    if !DIGITS.contains(&symbol) && ![START, FIELD, END].contains(&symbol) {
        return Err(ObjectFormatError::InvalidData);
    }
    *lrc ^= symbol & 0x1e;
    Ok(symbol)
}

fn read_digits(
    bits: &mut Bits<'_>,
    lrc: &mut u8,
    limit: usize,
) -> Result<String, ObjectFormatError> {
    let mut result = String::new();
    for _ in 0..limit {
        let symbol = read_symbol(bits, lrc)?;
        let digit = DIGITS
            .iter()
            .position(|value| *value == symbol)
            .ok_or(ObjectFormatError::InvalidData)?;
        result.push((b'0' + digit as u8) as char);
    }
    Ok(result)
}

fn read_field(
    bits: &mut Bits<'_>,
    lrc: &mut u8,
    limit: usize,
    end: u8,
) -> Result<String, ObjectFormatError> {
    let mut result = String::new();
    loop {
        let symbol = read_symbol(bits, lrc)?;
        if symbol == end {
            return Ok(result);
        }
        if result.len() >= limit {
            return Err(ObjectFormatError::InvalidData);
        }
        let digit = DIGITS
            .iter()
            .position(|value| *value == symbol)
            .ok_or(ObjectFormatError::InvalidData)?;
        result.push((b'0' + digit as u8) as char);
    }
}

struct Bits<'a> {
    data: &'a [u8],
    position: usize,
}
impl<'a> Bits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }
    fn read(&mut self) -> Option<u8> {
        if self.remaining() < 5 {
            return None;
        }
        let mut value = 0;
        for _ in 0..5 {
            value = (value << 1) | ((self.data[self.position / 8] >> (7 - self.position % 8)) & 1);
            self.position += 1;
        }
        Some(value)
    }
    fn remaining(&self) -> usize {
        self.data.len() * 8 - self.position
    }
    fn trailing_nonzero(&self) -> bool {
        (self.position..self.data.len() * 8)
            .any(|bit| self.data[bit / 8] & (1 << (7 - bit % 8)) != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_reject_bad_parity_lrc_and_fields() {
        let mut value = Fascn::zero();
        value.agency = "1234".into();
        let encoded = value.encode().unwrap();
        assert_eq!(encoded.len(), 25);
        value.all_zero = false;
        assert_eq!(Fascn::decode(&encoded).unwrap(), value);
        let mut bad = encoded.clone();
        bad[0] ^= 1;
        assert!(Fascn::decode(&bad).is_err());
        let mut bad = encoded.clone();
        bad[20] ^= 2;
        assert!(Fascn::decode(&bad).is_err());
        let mut bad = encoded;
        bad.push(0);
        assert!(Fascn::decode(&bad).is_err());
    }

    #[test]
    fn all_zero_sentinel() {
        assert_eq!(
            Fascn::decode(&[0; 25]).unwrap().encode().unwrap(),
            vec![0; 25]
        );
        assert!(Fascn::decode(&[0; 6]).is_err());
    }
}
