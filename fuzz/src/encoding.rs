//! Inverse of the `arbitrary` decoding used by the fuzz targets, for writing checked-in seeds.

/// Push the four discriminant bytes that `arbitrary` decodes as variant `index` of an enum
/// with `count` variants.
pub(crate) fn push_variant(bytes: &mut Vec<u8>, index: u64, count: u64) {
    let selector = (((index << 32) + count - 1) / count) as u32;
    bytes.extend_from_slice(&selector.to_le_bytes());
}

/// Bytes that `Unstructured::int_in_range(0..=max)` decodes as `value`.
///
/// `int_in_range` reads one big-endian byte per 8 bits of `max` and reduces modulo
/// `max + 1`, so a value already in range encodes as itself.
pub(crate) fn encode_int_in_range<T: Into<u64>>(value: T, max: T) -> Vec<u8> {
    let (value, max) = (value.into(), max.into());
    assert!(value <= max, "value {value} out of range 0..={max}");
    let len = (u64::BITS - max.leading_zeros()).div_ceil(8) as usize;
    value.to_be_bytes()[8 - len..].to_vec()
}
