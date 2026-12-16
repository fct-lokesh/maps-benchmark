use std::{collections::HashMap, fmt::Debug, hash::Hash};

// Id-Generator Module
#[derive(Debug)]
pub struct IdGenerator<V: Debug> {
    map: HashMap<V, u32>,
    counter: u32,
    id2val_list: Vec<V>,
}

impl<V> IdGenerator<V>
where
    V: Hash + Eq + Clone + Debug,
{
    pub fn new() -> Self {
        Self { map: HashMap::new(), counter: 0, id2val_list: Vec::new() }
    }

    #[inline]
    pub fn generate_id(&mut self, val: V) -> u32 {
        if let Some(id) = self.map.get(&val) {
            *id
        } else {
            let id = self.fetch_add();
            self.id2val_list.push(val.clone());
            assert_eq!(self.id2val_list.last(), self.id2val_list.get(id as usize));
            if self.map.insert(val, id).is_some() {
                panic!("Logically and Practically Infaliable")
            }
            id
        }
    }

    #[inline]
    pub fn get_id(&self, val: &V) -> Option<u32> {
        self.map.get(val).map(|id| *id)
    }

    #[inline]
    pub fn key_by_id(&self, id: u32) -> Option<&V> {
        self.id2val_list.get(id as usize)
    }

    #[inline]
    fn fetch_add(&mut self) -> u32 {
        let ret = self.counter;
        self.counter += 1;
        ret
    }

    pub fn get_list(&self) -> Vec<V> {
        self.id2val_list.clone()
    }
}
