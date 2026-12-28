// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Ordered map backed by a sorted VecDeque while small and a BTreeMap when large.

use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

enum Store<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub struct L1Map<K, V> {
    store: Store<K, V>,
}

impl<K, V> Default for L1Map<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> L1Map<K, V> {
    pub fn new() -> Self {
        Self {
            store: Store::Small(VecDeque::new()),
        }
    }
}

pub enum L1MapIntoIter<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}

impl<K, V> Iterator for L1MapIntoIter<K, V> {
    type Item = (K, V);

    fn next(&mut self) -> Option<(K, V)> {
        match self {
            L1MapIntoIter::Large(it) => it.next(),
            L1MapIntoIter::Small(it) => it.next(),
        }
    }
}

impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = L1MapIntoIter<K, V>;

    fn into_iter(self) -> L1MapIntoIter<K, V> {
        match self.store {
            Store::Large(m) => L1MapIntoIter::Large(m.into_iter()),
            Store::Small(d) => L1MapIntoIter::Small(d.into_iter()),
        }
    }
}
