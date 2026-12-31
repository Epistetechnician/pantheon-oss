use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];

#[derive(Default, Debug)]
pub struct Tree {
    levels: Vec<Vec<Hash>>,
}

fn join(left: &Hash, right: &Hash) -> Hash {
    Sha256::new()
        .chain_update([1])
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

fn split(size: u64) -> u64 {
    size.next_power_of_two() / 2
}

impl Tree {
    pub fn push(&mut self, leaf: Hash) {
        let mut hash = leaf;
        for level in 0.. {
            if self.levels.len() == level {
                self.levels.push(Vec::new());
            }
            let row = &mut self.levels[level];
            row.push(hash);
            if row.len() % 2 == 1 {
                break;
            }
            hash = join(&row[row.len() - 2], &row[row.len() - 1]);
        }
    }

    #[must_use]
    pub fn size(&self) -> u64 {
        self.levels.first().map_or(0, |leaves| leaves.len() as u64)
    }

    fn whole(&self, from: u64, size: u64) -> Hash {
        let level = size.trailing_zeros();
        usize::try_from(from >> level)
            .ok()
            .and_then(|place| self.levels.get(level as usize)?.get(place))
            .copied()
            .expect("the caller stays inside the tree")
    }

    fn range(&self, from: u64, size: u64) -> Hash {
        if size.is_power_of_two() {
            return self.whole(from, size);
        }
        let left = split(size);
        join(
            &self.range(from, left),
            &self.range(from + left, size - left),
        )
    }

    #[must_use]
    pub fn root(&self, size: u64) -> Option<Hash> {
        match size {
            0 => Some(Sha256::digest([]).into()),
            _ if size > self.size() => None,
            _ => Some(self.range(0, size)),
        }
    }

    #[must_use]
    pub fn consistency(&self, old: u64, new: u64) -> Option<Vec<Hash>> {
        if old > new || new > self.size() {
            return None;
        }
        let mut path = Vec::new();
        if old == 0 || old == new {
            return Some(path);
        }
        let (mut from, mut old, mut size, mut known) = (0, old, new, true);
        while old != size {
            let left = split(size);
            if old <= left {
                path.push(self.range(from + left, size - left));
                size = left;
            } else {
                path.push(self.range(from, left));
                from += left;
                old -= left;
                size -= left;
                known = false;
            }
        }
        if !known {
            path.push(self.range(from, size));
        }
        path.reverse();
        Some(path)
    }
}

#[must_use]
pub fn verify_consistency(old: u64, new: u64, first: Hash, second: Hash, path: &[Hash]) -> bool {
    if old > new {
        return false;
    }
    if old == new {
        return path.is_empty() && first == second;
    }
    if old == 0 {
        let empty: Hash = Sha256::digest([]).into();
        return path.is_empty() && first == empty;
    }
    let mut path = path.to_vec();
    if old.is_power_of_two() {
        path.insert(0, first);
    }
    let (mut f, mut s) = (old - 1, new - 1);
    while f & 1 == 1 {
        f >>= 1;
        s >>= 1;
    }
    let Some((&start, rest)) = path.split_first() else {
        return false;
    };
    let (mut a, mut b) = (start, start);
    for c in rest {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            a = join(c, &a);
            b = join(c, &b);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            b = join(&b, c);
        }
        f >>= 1;
        s >>= 1;
    }
    a == first && b == second && s == 0
}
