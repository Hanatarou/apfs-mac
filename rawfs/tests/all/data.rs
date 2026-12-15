//! Test data the engines are fed: byte patterns that do not repeat at the
//! scale of a block, so a block put in the wrong place shows.

/// A pattern that varies with the position (stride 251, changing every
/// 4 KiB) and with `seed`.
pub fn stride(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i % 251) as u8 ^ seed ^ (i / 4096) as u8)
        .collect()
}

/// Pseudo-random bytes (xorshift32) from `seed`.
pub fn xorshift(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

/// The xorshift64 generator of the random-change tests: the same seed gives
/// the same run in every file.
pub struct Rng(pub u64);

/// An entry of the model a stress test keeps of a volume's tree.
#[derive(Clone, PartialEq, Debug)]
pub enum Node {
    Dir,
    File(Vec<u8>),
    Link(String),
}

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    /// A number below `n` (`n` of 0 counts as 1).
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    /// The same for an index or a count.
    pub fn pick(&mut self, n: usize) -> usize {
        self.below(n as u64) as usize
    }
}
