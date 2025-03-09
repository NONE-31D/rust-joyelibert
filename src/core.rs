//! Core Paillier encryption scheme supporting ciphertext addition and plaintext multiplication.
use std::collections::HashMap;

use std::borrow::{Borrow, Cow};
use std::ops::Neg;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{marker::PhantomData, time::Instant};

use crate::{traits::*, DecryptionTable, JoyeLibert};
use crate::{
    BigInt, DecryptionKey, EncryptionKey, Keypair,
    Paillier, RawCiphertext, RawPlaintext,
};
use curv::arithmetic::traits::*;

#[cfg(not(test))] 
pub use log::{info, warn}; // Use log crate when building application

#[cfg(test)]
use std::{println as info, println as warn};
use std::io::Write;
use std::fs::{self, OpenOptions};
use std::fs::File;



impl Keypair {
    /// Generate default encryption and decryption keys.
    pub fn keys(&self) -> (EncryptionKey, DecryptionKey) {
        (EncryptionKey::from(self), DecryptionKey::from(self))
    }
}

impl<'p, 'q, 'y, 'k, 'h> From<(&'p BigInt, &'q BigInt, &'y BigInt, &'k usize, &'h BigInt)> for Keypair {
    fn from((p, q, y, k, h): (&'p BigInt, &'q BigInt, &'y BigInt, &'k usize, &'h BigInt)) -> Keypair {
        Keypair {
            p: p.clone(),
            q: q.clone(),
            y: y.clone(),
            k: k.clone(),
            h: h.clone(),
        }
    }
}

// impl<'kp> From<&'kp Keypair> for MinimalEncryptionKey {
//     fn from(keypair: &'kp Keypair) -> Self {
//         MinimalEncryptionKey {
//             n: &keypair.p * &keypair.q,
//         }
//     }
// }

// impl<'e> From<&'e EncryptionKey> for MinimalEncryptionKey {
//     fn from(ek: &'e EncryptionKey) -> Self {
//         MinimalEncryptionKey { n: ek.n.clone() }
//     }
// }

// impl<'e> From<MinimalEncryptionKey> for EncryptionKey {
//     fn from(ek: MinimalEncryptionKey) -> Self {
//         let n = ek.n;
//         EncryptionKey { n }
//     }
// }

impl<'kp> From<&'kp Keypair> for EncryptionKey {
    fn from(keypair: &'kp Keypair) -> Self {
        
        EncryptionKey{
            n: keypair.p.clone() * keypair.q.clone(),
            y: keypair.y.clone(),
            k: keypair.k,
            h: keypair.h.clone(),
        }
    }
}

// // TODO[Morten] where is this needed?
// impl<'n> From<&'n BigInt> for EncryptionKey {
//     fn from(n: &'n BigInt) -> Self {
//         let minimal = MinimalEncryptionKey { n: n.clone() };
//         EncryptionKey::from(minimal)
//     }
// }

impl Serialize for EncryptionKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for EncryptionKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(EncryptionKey::deserialize(deserializer)?)
    }
}

// impl<'kp> From<&'kp Keypair> for MinimalDecryptionKey {
//     fn from(keypair: &'kp Keypair) -> Self {
//         MinimalDecryptionKey {
//             p: keypair.p.clone(),
//             q: keypair.q.clone(),
//         }
//     }
// }

// impl<'e> From<&'e DecryptionKey> for MinimalDecryptionKey {
//     fn from(dk: &'e DecryptionKey) -> Self {
//         MinimalDecryptionKey {
//             p: dk.p.clone(),
//             q: dk.q.clone(),
//         }
//     }
// }

// impl<'e> From<MinimalDecryptionKey> for DecryptionKey {
//     fn from(dk: MinimalDecryptionKey) -> Self {
//         let p = dk.p;
//         let q = dk.q;

//         DecryptionKey { p, q }
//     }
// }

impl<'kp> From<&'kp Keypair> for DecryptionKey {
    fn from(keypair: &'kp Keypair) -> DecryptionKey {
        DecryptionKey {
            p: keypair.p.clone(),
            q: keypair.q.clone(),
            y: keypair.y.clone(),
            k: keypair.k,
        }
    }
}

impl Serialize for DecryptionKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DecryptionKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(DecryptionKey::deserialize(deserializer)?)
    }
}

#[derive(Debug, PartialEq)]
pub struct Randomness(pub BigInt);

#[derive(Debug, PartialEq)]
pub struct PrecomputedRandomness(BigInt);

impl Randomness {
    pub fn sample(ek: &EncryptionKey) -> Randomness {
        Randomness(BigInt::sample_below(&ek.n))
    }
}

impl From<BigInt> for Randomness {
    fn from(x: BigInt) -> Randomness {
        Randomness(x)
    }
}

impl<'b> From<&'b BigInt> for Randomness {
    fn from(x: &'b BigInt) -> Randomness {
        Randomness(x.clone())
    }
}

impl<'b> From<BigInt> for RawPlaintext<'b> {
    fn from(x: BigInt) -> Self {
        RawPlaintext(Cow::Owned(x))
    }
}

impl<'b> From<&'b BigInt> for RawPlaintext<'b> {
    fn from(x: &'b BigInt) -> Self {
        RawPlaintext(Cow::Borrowed(x))
    }
}

impl<'b> From<RawPlaintext<'b>> for BigInt {
    fn from(x: RawPlaintext<'b>) -> Self {
        x.0.into_owned()
    }
}

impl<'b> From<BigInt> for RawCiphertext<'b> {
    fn from(x: BigInt) -> Self {
        RawCiphertext(Cow::Owned(x))
    }
}

impl<'b> From<&'b BigInt> for RawCiphertext<'b> {
    fn from(x: &'b BigInt) -> Self {
        RawCiphertext(Cow::Borrowed(x))
    }
}

impl<'b> From<RawCiphertext<'b>> for BigInt {
    fn from(x: RawCiphertext<'b>) -> Self {
        x.0.into_owned()
    }
}

/// change into JL scheme 
impl<'m, 'd> Encrypt<EncryptionKey, RawPlaintext<'m>, RawCiphertext<'d>> for JoyeLibert {
    fn encrypt(ek: &EncryptionKey, m: RawPlaintext<'m>) -> RawCiphertext<'d> {
        
        // // 17
        // let mut x = Randomness::sample(ek);
        // // Pick a random x in Z_N^*
        // while  x.0.cmp(&BigInt::zero()).is_eq() {
        //     x = Randomness::sample(ek);
        // }


        let mut r = Randomness::sample(ek);
        // Pick a random x in Z_N^*
        while  r.0.cmp(&BigInt::zero()).is_eq() {
            r = Randomness::sample(ek);
        }


        // ccs23 ver
        // info!("x: {:?}", x);

    
        // Compute 2^msgsize
        // info!("k_exp: {:?}", k_exp);
    
        // let mut tmp1 = BigInt::new();
        // let mut tmp2 = BigInt::new();
    
        // tmp1 = ek.y.pow()

        let mut tmp1 = BigInt::mod_pow(&ek.y, &m.0.borrow(), &ek.n);
        
        // origin JL
        let mut k_exp = BigInt::ui_pow_ui(2, ek.k as u32);
        let mut tmp2 = BigInt::mod_pow(&r.0, &k_exp, &ek.n);

        // // JL 2021
        // let mut tmp2 = BigInt::mod_pow(&ek.h, &r.0.borrow(), &ek.n);

        // info!("tmp1: {:?}", tmp1);
        // info!("tmp2: {:?}", tmp2);
    
    
        // info!("c: {:?}", *c);
        let c = (tmp1 * tmp2) % ek.n.borrow();
        // *c = tmp1.borrow() * tmp2.borrow();
        // // info!("c: {:?}", *c);
        // *c = c.borrow() % N;
        // // info!("c: {:?}", *c);


        // let r = Randomness::sample(ek);
        // let rn = BigInt::mod_pow(&r.0, &ek.n, &ek.nn);
        // let gm: BigInt = (m.0.borrow() as &BigInt * &ek.n + 1) % &ek.nn;
        // let c = (gm * rn) % &ek.nn;
        info!("enc result: {:?}", c);
        RawCiphertext(Cow::Owned(c))
    }
}

// impl<'m, 'r, 'd>
//     EncryptWithChosenRandomness<EncryptionKey, RawPlaintext<'m>, &'r Randomness, RawCiphertext<'d>>
//     for Paillier
// {
//     fn encrypt_with_chosen_randomness(
//         ek: &EncryptionKey,
//         m: RawPlaintext<'m>,
//         r: &'r Randomness,
//     ) -> RawCiphertext<'d> {
//         let rn = BigInt::mod_pow(&r.0, &ek.n, &ek.nn);
//         let gm: BigInt = (m.0.borrow() as &BigInt * &ek.n + 1) % &ek.nn;
//         let c = (gm * rn) % &ek.nn;
//         RawCiphertext(Cow::Owned(c))
//     }
// }

// impl<'m, 'r, 'd>
//     EncryptWithChosenRandomness<
//         EncryptionKey,
//         RawPlaintext<'m>,
//         &'r PrecomputedRandomness,
//         RawCiphertext<'d>,
//     > for Paillier
// {
//     fn encrypt_with_chosen_randomness(
//         ek: &EncryptionKey,
//         m: RawPlaintext<'m>,
//         rn: &'r PrecomputedRandomness,
//     ) -> RawCiphertext<'d> {
//         let gm: BigInt = (m.0.borrow() as &BigInt * &ek.n + 1) % &ek.nn;
//         let c = (gm * &rn.0) % &ek.nn;
//         RawCiphertext(Cow::Owned(c))
//     }
// }

// impl<'m, 'd> Encrypt<DecryptionKey, RawPlaintext<'m>, RawCiphertext<'d>> for Paillier {
//     fn encrypt(dk: &DecryptionKey, m: RawPlaintext<'m>) -> RawCiphertext<'d> {
//         let dk_pp = &dk.p * &dk.p;
//         let dk_qq = &dk.q * &dk.q;
//         let dk_n = &dk.q * &dk.p;
//         let dk_ppinv = BigInt::mod_inv(&dk_pp, &dk_qq).unwrap();
//         let (mp, mq) = crt_decompose(m.0.borrow(), &dk_pp, &dk_qq);
//         let (cp, cq) = join(
//             || {
//                 let rp = BigInt::sample_below(&dk.p);
//                 let rnp = BigInt::mod_pow(&rp, &dk_n, &dk_pp);
//                 let gmp = (1 + mp * &dk_n) % &dk_pp; // TODO[Morten] maybe there's more to get here
//                 (gmp * rnp) % &dk_pp
//             },
//             || {
//                 let rq = BigInt::sample_below(&dk.q);
//                 let rnq = BigInt::mod_pow(&rq, &dk_n, &dk_qq);
//                 let gmq = (1 + mq * &dk_n) % &dk_qq; // TODO[Morten] maybe there's more to get here
//                 (gmq * rnq) % &dk_qq
//             },
//         );
//         let c = crt_recombine(cp, cq, &dk_pp, &dk_qq, &dk_ppinv);
//         RawCiphertext(Cow::Owned(c))
//     }
// }

// impl<'m, 'r, 'd>
//     EncryptWithChosenRandomness<DecryptionKey, RawPlaintext<'m>, &'r Randomness, RawCiphertext<'d>>
//     for Paillier
// {
//     fn encrypt_with_chosen_randomness(
//         dk: &DecryptionKey,
//         m: RawPlaintext<'m>,
//         r: &'r Randomness,
//     ) -> RawCiphertext<'d> {
//         let dk_pp = &dk.p * &dk.p;
//         let dk_qq = &dk.q * &dk.q;
//         let dk_n = &dk.q * &dk.p;
//         let dk_ppinv = BigInt::mod_inv(&dk_pp, &dk_qq).unwrap();
//         let (mp, mq) = crt_decompose(m.0.borrow(), &dk_pp, &dk_qq);
//         let (rp, rq) = crt_decompose(&r.0, &dk_pp, &dk_qq);
//         let (cp, cq) = join(
//             || {
//                 let rnp = BigInt::mod_pow(&rp, &dk_n, &dk_pp);
//                 let gmp = (1 + mp * &dk_n) % &dk_pp; // TODO[Morten] maybe there's more to get here
//                 (gmp * rnp) % &dk_pp
//             },
//             || {
//                 let rnq = BigInt::mod_pow(&rq, &dk_n, &dk_qq);
//                 let gmq = (1 + mq * &dk_n) % &dk_qq; // TODO[Morten] maybe there's more to get here
//                 (gmq * rnq) % &dk_qq
//             },
//         );
//         let c = crt_recombine(cp, cq, &dk_pp, &dk_qq, &dk_ppinv);
//         RawCiphertext(Cow::Owned(c))
//     }
// }

// impl<'m, 'r, 'd>
//     EncryptWithChosenRandomness<
//         DecryptionKey,
//         RawPlaintext<'m>,
//         &'r PrecomputedRandomness,
//         RawCiphertext<'d>,
//     > for Paillier
// {
//     fn encrypt_with_chosen_randomness(
//         dk: &DecryptionKey,
//         m: RawPlaintext<'m>,
//         rn: &'r PrecomputedRandomness,
//     ) -> RawCiphertext<'d> {
//         let dk_n = &dk.q * &dk.p;
//         let dk_nn = &dk_n * &dk_n;
//         let gm = (1 + m.0.borrow() as &BigInt * &dk_n) % &dk_nn;
//         let c = (gm * &rn.0) % &dk_nn;
//         RawCiphertext(Cow::Owned(c))
//     }
// }

// impl<'ek, 'r> PrecomputeRandomness<&'ek EncryptionKey, &'r BigInt, PrecomputedRandomness>
//     for Paillier
// {
//     fn precompute(ek: &'ek EncryptionKey, r: &'r BigInt) -> PrecomputedRandomness {
//         let rn = BigInt::mod_pow(r, &ek.n, &ek.nn);
//         PrecomputedRandomness(rn)
//     }
// }

// impl<'c, 'd> Rerandomize<EncryptionKey, RawCiphertext<'c>, RawCiphertext<'d>> for Paillier {
//     fn rerandomize(ek: &EncryptionKey, c: RawCiphertext<'c>) -> RawCiphertext<'d> {
//         let r = BigInt::sample_below(&ek.n);
//         let rn = BigInt::mod_pow(&r, &ek.n, &ek.nn);
//         let d = (c.0.borrow() as &BigInt * rn) % &ek.nn;
//         RawCiphertext(Cow::Owned(d))
//     }
// }


impl<'c> PrecomputeTable<DecryptionKey, &'c RawCiphertext<'c>, DecryptionTable, usize> for JoyeLibert {
    fn precom_table(dk: &DecryptionKey, _: &'c RawCiphertext<'c>, dt: &mut DecryptionTable) {

        let s: usize = 13;
        // let dk_n = &dk.p * &dk.q;
        let k = dk.k;
        let n = dk.k.div_ceil(s);
        // let r = n * s - k;


        let s = 13;
        // let mut tb:HashMap<BigInt, u32> = HashMap::new();
        // let mut td: Vec<BigInt> =  vec![BigInt::new(); dk.k.div_ceil(s)*(2_usize.pow(s as u32))]; // (0..n).map(|i| &TD[i]).collect();

        dt.TB = HashMap::new();
        dt.TD = vec![BigInt::new(); dk.k.div_ceil(s)*(2_usize.pow(s as u32))]; // (0..n).map(|i| &TD[i]).collect();

        let mut s_pow = BigInt::ui_pow_ui(2, s as u32);
        s_pow =  BigInt::from(&dk.p.clone()-1) / s_pow;
        let mut start = BigInt::powm(&dk.y, &s_pow, &dk.p);
        let mut key = BigInt::one().clone();

        for i in 0..(2 as u32).pow(s as u32) {//.rev() {
            dt.TB.insert(key.clone(), i);
            // info!("test {:?}", TB[&key]);
            key *= start.clone();
            key %= dk.p.clone();
            
        }

        let mut h_start = BigInt::ui_pow_ui(2, k as u32);
        h_start = BigInt::from(dk.p.clone()-1) / h_start;
        h_start = BigInt::powm(&dk.y, &h_start.neg(), &dk.p);


        // let mut key = Mpz::new();

        for j in 0..n-1 {
            let j_u32 = j as u32;
            let mut start = BigInt::powm(&h_start, &BigInt::ui_pow_ui(2, j_u32*(s as u32).clone()), &dk.p);
            key = BigInt::one().clone();
            for i in 0..2_usize.pow(s as u32) {
                dt.TD[2_usize.pow(s as u32) * j  + i] =  key.clone();
                key = (key.clone() * start.clone()) % dk.p.clone();
            }
        };

    }

    fn precom_table_with_size(dk: &DecryptionKey, _: &'c RawCiphertext<'c>, dt: &mut DecryptionTable, s: usize) {

        let k = dk.k;
        let n = dk.k.div_ceil(s);
        dt.s = s;
        dt.TB = HashMap::new();
        dt.TD = vec![BigInt::new(); dk.k.div_ceil(s)*(2_usize.pow(s as u32))]; // (0..n).map(|i| &TD[i]).collect();

        let mut s_pow = BigInt::ui_pow_ui(2, s as u32);
        s_pow =  BigInt::from(&dk.p.clone()-1) / s_pow;
        let mut start = BigInt::powm(&dk.y, &s_pow, &dk.p);
        let mut key = BigInt::one().clone();

        for i in 0..(2 as u32).pow(s as u32) {//.rev() {
            dt.TB.insert(key.clone(), i);
            // info!("test {:?}", TB[&key]);
            key *= start.clone();
            key %= dk.p.clone();
            
        }

        let mut h_start = BigInt::ui_pow_ui(2, k as u32);
        h_start = BigInt::from(dk.p.clone()-1) / h_start;
        h_start = BigInt::powm(&dk.y, &h_start.neg(), &dk.p);


        // let mut key = Mpz::new();

        for j in 0..n-1 {
            let j_u32 = j as u32;
            let mut start = BigInt::powm(&h_start, &BigInt::ui_pow_ui(2, j_u32*(s as u32).clone()), &dk.p);
            key = BigInt::one().clone();
            for i in 0..2_usize.pow(s as u32) {
                dt.TD[2_usize.pow(s as u32) * j  + i] =  key.clone();
                key = (key.clone() * start.clone()) % dk.p.clone();
            }
        };

    }
}  


/// TODO
///
/// Efficient decryption using CRT based on [Paillier99, section 7](http://citeseerx.ist.psu.edu/viewdoc/download?doi=10.1.1.112.4035&rep=rep1&type=pdf)
// impl<'c, 'm> Decrypt<DecryptionKey, RawCiphertext<'c>, RawPlaintext<'m>, DecryptionTable> for JoyeLibert {
//     fn decrypt(dk: &DecryptionKey, c: RawCiphertext<'c>, dt: DecryptionTable) -> RawPlaintext<'m> {
//         Self::decrypt(dk, &c, dt)
//     }

//     fn decrypt2(dk: &DecryptionKey, c: RawCiphertext<'c>, dt: DecryptionTable) -> RawPlaintext<'m> {
//         Self::decrypt(dk, &c, dt)
//     }
// }


/// TODO
///
/// Efficient decryption using CRT based on [Paillier99, section 7](http://citeseerx.ist.psu.edu/viewdoc/download?doi=10.1.1.112.4035&rep=rep1&type=pdf)
impl<'c, 'm> Decrypt<DecryptionKey, &'c RawCiphertext<'c>, RawPlaintext<'m>, DecryptionTable> for JoyeLibert {
    fn decrypt(dk: &DecryptionKey, c: &'c RawCiphertext<'c>, dt: &mut DecryptionTable) -> RawPlaintext<'m> {
        let start_time = Instant::now();


        let s: usize = dt.s;
        let dk_n = &dk.p * &dk.q;
        let k = dk.k;
        let n = k.div_ceil(s);
        let r = n * s - k;


        // let start_time = Instant::now();
        // let mut TB: HashMap<BigInt, u32> = HashMap::new();
        // let mut TD: Vec<BigInt> =  vec![BigInt::new(); n*(2_usize.pow(s as u32))]; // (0..n).map(|i| &TD[i]).collect();
        // let mut dt = DecryptionTable {TB, TD};

        // dt = JoyeLibert::precom_table(dk, c, dt);
        let TB = &dt.TB;
        let TD = &dt.TD;

        // let end = Instant::now();
        // let elapsed_time = end.duration_since(start_time);
        // info!("precom table: {:?}", elapsed_time);
        



        let mut B: u32 = 1;
        let mut D = BigInt::new();
        let mut C = BigInt::new();

        let mut m = BigInt::new();

        let mut exp_msgsize = BigInt::new();
        let mut exp_y = BigInt::new();
        let mut neg_exp_y = BigInt::new();
        let mut p_1 = BigInt::new();

        // info!("c: {:?}", *c);
        p_1 = BigInt::from(dk.p.borrow() - 1);
        // // p_1 -= 1;
        // info!("p: {:?}", *p);
        // info!("p_1 = p - 1: {:?}", p_1);
        // info!("p_1 = p - 1: {:?}", dk.p.bit_length());

        exp_msgsize = BigInt::ui_pow_ui(2, dk.k as u32);
        info!("exp_msgsize: {:?}", exp_msgsize);

        exp_y = p_1.borrow() / exp_msgsize.borrow();
        neg_exp_y = BigInt::neg(exp_y.clone());
        // info!("exp_y: {:?}", exp_y.borrow());
        // info!("neg_exp_y: {:?}", neg_exp_y);

        D = BigInt::mod_pow(&dk.y, &neg_exp_y, &dk.p);
        C = BigInt::mod_pow(&c.0, &exp_y, &dk.p);
        // info!("C: {:?}", C);
        // info!("D: {:?}", D);


        let mut exp_c = BigInt::new();

        let mut z = BigInt::new();
        for i in 0..(n-1) {
            let exp_c = BigInt::ui_pow_ui(2, (k - (i + 1) * s) as u32);
            z = BigInt::powm(&C, &exp_c, &dk.p);
            // info!("is z in B? {}", TB.contains_key(&z));
            // info!("z at i={}: {}", i, &z);
            // info!("zbit={}: {}", i, z.bit_length());
            // info!("B at i={}: {}", i, TB[&(z.clone())]);
            B = TB[&z];
            
            
            // TD
            // info!("B at i={}: {}", i, B);
            let new_idx = (i as usize) * 2_usize.pow(s as u32) + B as usize;
            C *= TD[new_idx].borrow();
            C %= &dk.p.clone(); 

            let mut exp_2_is = BigInt::new();
            exp_2_is.setbit((i*s) as usize);


            m += BigInt::from(B) * exp_2_is;
            // *m += Mpz::from((B as u32) << i*s); // B 자료형이 문제임 shift 관련 함수 확인 필요 
            // info!("msg: {:?}", m.to_str_radix(2).as_bytes());
        }

        // Finalize
        B = TB[&C];
        m += BigInt::from(B) * BigInt::ui_pow_ui(2,((n-1)*s - r) as u32);
        
        


        // // Decryption 
        // let mut cnt = 0;
        // // let total = Instant::now();

        // for j in 1..dk.k as u32 {
        //     // let start_time = Instant::now();

        //     exp_c = BigInt::ui_pow_ui(2, dk.k as u32 - j);
        //     z = BigInt::mod_pow(&C, &exp_c, &dk.p); // bitbybit 에서 TC 계산과 동일부 
        //     // z = C.powm(&exp_c, &p);
        //     cnt += 1;
        //     // info!("exp_c: {:?}", exp_c);
        //     // info!("z: {:?}", z);

        //     if z != BigInt::one() {
        //         // info!("z != 1");
        //         m += BigInt::from(B);
        //         C *= D.clone();
        //         C %= dk.p.clone();
        //     }

        //     B += B.clone(); // B = 2*B - 비트 자리수 하나씩 올리는거 
        //     D = D.clone() * D.clone();
        //     D %= dk.p.clone(); //.powm(&Mpz::from(2), &p);
        //     // let end_time = Instant::now();
        //     // let elapsed_time = end_time.duration_since(start_time);
        //     // // info!("elapsed_time {:?}", elapsed_time);
        //     // total.checked_add(elapsed_time);
        // }

        // // println!("avg {:?}", total.into() / cnt);
        // // info!("avg {:?}", total);

        // // info!("C: {:?}", C);
        // // info!("exp_cnt: {:?}",cnt);


        // // Finalize
        // if C != BigInt::one() {
        //     // info!("C != 1");
        //     m += BigInt::from(B.clone());
        //     // info!("m: {:?}", m);
        // }
        info!("m: {:?}", m);
        let end = Instant::now();
        let elapsed_time = end.duration_since(start_time);

        println!(">>>>>>decrypt total: {:?}", elapsed_time);

        RawPlaintext(Cow::Owned(m))
    }

    fn decrypt2(dk: &DecryptionKey, c: &'c RawCiphertext<'c>, dt: &DecryptionTable, start: Instant) -> RawPlaintext<'m> {
            
            let start_time = Instant::now();
            let end2 = Instant::now();
            let elapsed_time2 = start_time.duration_since(start);
    
            println!(">>>>>>func calling total: {:?}", elapsed_time2);
    
            let s: usize = dt.s;
            // let dk_n = &dk.p * &dk.q;
            let k = dk.k;
            let n = k.div_ceil(s);
            let r = n * s - k;
    
    
            // let start_time = Instant::now();
            // let mut TB: HashMap<BigInt, u32> = HashMap::new();
            // let mut TD: Vec<BigInt> =  vec![BigInt::new(); n*(2_usize.pow(s as u32))]; // (0..n).map(|i| &TD[i]).collect();
            // let mut dt = DecryptionTable {TB, TD};
    
            // dt = JoyeLibert::precom_table(dk, c, dt);
            
            let TB = &dt.TB;
            let TD = &dt.TD;
    
            // let end = Instant::now();
            // let elapsed_time = end.duration_since(start_time);
            // info!("precom table: {:?}", elapsed_time);
            
    
    
    
            let mut B: u32 = 1;
            let mut D = BigInt::new();
            let mut C = BigInt::new();
    
            let mut m = BigInt::new();
    
            let mut exp_msgsize = BigInt::new();
            let mut exp_y = BigInt::new();
            let mut neg_exp_y = BigInt::new();
            let mut p_1 = BigInt::new();
    
            // info!("c: {:?}", *c);
            p_1 = BigInt::from(dk.p.borrow() - 1);
            // // p_1 -= 1;
            // info!("p: {:?}", *p);
            // info!("p_1 = p - 1: {:?}", p_1);
            // info!("p_1 = p - 1: {:?}", dk.p.bit_length());
    
            exp_msgsize = BigInt::ui_pow_ui(2, dk.k as u32);
            info!("exp_msgsize: {:?}", exp_msgsize);
    
            exp_y = p_1.borrow() / exp_msgsize.borrow();
            neg_exp_y = BigInt::neg(exp_y.clone());
            // info!("exp_y: {:?}", exp_y.borrow());
            // info!("neg_exp_y: {:?}", neg_exp_y);
    
            D = BigInt::mod_pow(&dk.y, &neg_exp_y, &dk.p);
            C = BigInt::mod_pow(&c.0, &exp_y, &dk.p);
            // info!("C: {:?}", C);
            // info!("D: {:?}", D);
    
    
            let mut exp_c = BigInt::new();
    
            let mut z = BigInt::new();
            for i in 0..(n-1) {
                let exp_c = BigInt::ui_pow_ui(2, (k - (i + 1) * s) as u32);
                z = BigInt::powm(&C, &exp_c, &dk.p);
                // info!("is z in B? {}", TB.contains_key(&z));
                // info!("z at i={}: {}", i, &z);
                // info!("B at i={}: {}", i, TB[&(z.clone())]);
                B = dt.TB[&z];
                
                
                // TD
                // info!("B at i={}: {}", i, B);
                let new_idx = (i as usize) * 2_usize.pow(s as u32) + B as usize;
                C *= TD[new_idx].borrow();
                C %= &dk.p.clone(); 
    
                let mut exp_2_is = BigInt::new();
                exp_2_is.setbit((i*s) as usize);
    
    
                m += BigInt::from(B) * exp_2_is;
                // *m += Mpz::from((B as u32) << i*s); // B 자료형이 문제임 shift 관련 함수 확인 필요 
                // info!("msg: {:?}", m.to_str_radix(2).as_bytes());
            }
    
            // Finalize
            B = TB[&C];
            m += BigInt::from(B) * BigInt::ui_pow_ui(2,((n-1)*s - r) as u32);
            
            // TB.
            // TD.clear(); 
    
    
            // // Decryption 
            // let mut cnt = 0;
            // // let total = Instant::now();
    
            // for j in 1..dk.k as u32 {
            //     // let start_time = Instant::now();
    
            //     exp_c = BigInt::ui_pow_ui(2, dk.k as u32 - j);
            //     z = BigInt::mod_pow(&C, &exp_c, &dk.p); // bitbybit 에서 TC 계산과 동일부 
            //     // z = C.powm(&exp_c, &p);
            //     cnt += 1;
            //     // info!("exp_c: {:?}", exp_c);
            //     // info!("z: {:?}", z);
    
            //     if z != BigInt::one() {
            //         // info!("z != 1");
            //         m += BigInt::from(B);
            //         C *= D.clone();
            //         C %= dk.p.clone();
            //     }
    
            //     B += B.clone(); // B = 2*B - 비트 자리수 하나씩 올리는거 
            //     D = D.clone() * D.clone();
            //     D %= dk.p.clone(); //.powm(&Mpz::from(2), &p);
            //     // let end_time = Instant::now();
            //     // let elapsed_time = end_time.duration_since(start_time);
            //     // // info!("elapsed_time {:?}", elapsed_time);
            //     // total.checked_add(elapsed_time);
            // }
    
            // // println!("avg {:?}", total.into() / cnt);
            // // info!("avg {:?}", total);
    
            // // info!("C: {:?}", C);
            // // info!("exp_cnt: {:?}",cnt);
    
    
            // // Finalize
            // if C != BigInt::one() {
            //     // info!("C != 1");
            //     m += BigInt::from(B.clone());
            //     // info!("m: {:?}", m);
            // }
            // info!("m: {:?}", m.clone());
            
            let m_ = RawPlaintext(Cow::Owned(m.clone()));
            let end = Instant::now();
            let elapsed_time = end.duration_since(start_time);
    
            // println!(">>>>>>decrypt end: {:?}", end);
            // println!(">>>>>>decrypt total: {:?}", elapsed_time);


            m_
    
            
    }

    fn test() {
        
    }

}

// impl<'c, 'm> Open<DecryptionKey, RawCiphertext<'c>, RawPlaintext<'m>, Randomness> for JoyeLibert {
//     fn open(dk: &DecryptionKey, c: RawCiphertext<'c>) -> (RawPlaintext<'m>, Randomness) {
//         Self::open(dk, &c)
//     }
// }

// impl<'c, 'm> Open<DecryptionKey, &'c RawCiphertext<'c>, RawPlaintext<'m>, Randomness> for JoyeLibert {
//     fn open(dk: &DecryptionKey, c: &'c RawCiphertext<'c>) -> (RawPlaintext<'m>, Randomness) {
//         let dk_n = &dk.p * &dk.q;
//         let dk_nn = &dk_n * &dk_n;

//         let m = Self::decrypt(dk, c);
//         let gminv = (BigInt::one() - (m.0.borrow() as &BigInt) * &dk_n) % &dk_nn;
//         let rn = (c.0.borrow() as &BigInt * gminv) % &dk_nn;
//         let r = extract_nroot(dk, &rn);
//         (m, Randomness(r))
//     }
// }

impl<'c1, 'c2, 'd> Add<EncryptionKey, RawCiphertext<'c1>, RawCiphertext<'c2>, RawCiphertext<'d>>
    for JoyeLibert
{
    fn add(
        ek: &EncryptionKey,
        c1: RawCiphertext<'c1>,
        c2: RawCiphertext<'c2>,
    ) -> RawCiphertext<'d> {
        let d = (c1.0.borrow() as &BigInt * c2.0.borrow() as &BigInt) % &ek.n;
        RawCiphertext(Cow::Owned(d))
    }
}

impl<'c, 'm, 'd> Add<EncryptionKey, RawCiphertext<'c>, RawPlaintext<'m>, RawCiphertext<'d>>
    for JoyeLibert
{
    fn add(ek: &EncryptionKey, c: RawCiphertext<'c>, m: RawPlaintext<'m>) -> RawCiphertext<'d> {
        let c1 = c.0.borrow() as &BigInt;
        let c2 = (m.0.borrow() as &BigInt * &ek.n + 1) % &ek.n;
        let d = (c1 * c2) % &ek.n;
        RawCiphertext(Cow::Owned(d))
    }
}

impl<'c, 'm, 'd> Add<EncryptionKey, RawPlaintext<'m>, RawCiphertext<'c>, RawCiphertext<'d>>
    for JoyeLibert
{
    fn add(ek: &EncryptionKey, m: RawPlaintext<'m>, c: RawCiphertext<'c>) -> RawCiphertext<'d> {
        let c1 = (m.0.borrow() as &BigInt * &ek.n + 1) % &ek.n;
        let c2 = c.0.borrow() as &BigInt;
        let d = (c1 * c2) % &ek.n;
        RawCiphertext(Cow::Owned(d))
    }
}

impl<'c, 'm, 'd> Mul<EncryptionKey, RawCiphertext<'c>, RawPlaintext<'m>, RawCiphertext<'d>>
    for JoyeLibert
{
    fn mul(ek: &EncryptionKey, c: RawCiphertext<'c>, m: RawPlaintext<'m>) -> RawCiphertext<'d> {
        // c^m mod N(=ek.n) 
        RawCiphertext(Cow::Owned(BigInt::mod_pow(
            c.0.borrow(),
            m.0.borrow(),
            &ek.n,
        )))
    }
}

impl<'c, 'm, 'd> Mul<EncryptionKey, RawPlaintext<'m>, RawCiphertext<'c>, RawCiphertext<'d>>
    for JoyeLibert
{
    fn mul(ek: &EncryptionKey, m: RawPlaintext<'m>, c: RawCiphertext<'c>) -> RawCiphertext<'d> {
        RawCiphertext(Cow::Owned(BigInt::mod_pow(
            c.0.borrow(),
            m.0.borrow(),
            &ek.n,
        )))
    }
}

fn h(p: &BigInt, pp: &BigInt, n: &BigInt) -> BigInt {
    // here we assume:
    //  - p \in {P, Q}
    //  - n = P * Q
    //  - g = 1 + n

    // compute g^{p-1} mod p^2
    let gp = (1 - n) % pp;
    // compute L_p(.)
    let lp = l(&gp, p);
    // compute L_p(.)^{-1}
    BigInt::mod_inv(&lp, p).unwrap()
}

fn l(u: &BigInt, n: &BigInt) -> BigInt {
    (u - 1) / n
}

fn crt_decompose<X, M1, M2>(x: X, m1: M1, m2: M2) -> (BigInt, BigInt)
where
    X: Borrow<BigInt>,
    M1: Borrow<BigInt>,
    M2: Borrow<BigInt>,
{
    (x.borrow() % m1.borrow(), x.borrow() % m2.borrow())
}

fn crt_recombine<X1, X2, M1, M2, I>(x1: X1, x2: X2, m1: M1, m2: M2, m1inv: I) -> BigInt
where
    X1: Borrow<BigInt>,
    X2: Borrow<BigInt>,
    M1: Borrow<BigInt>,
    M2: Borrow<BigInt>,
    I: Borrow<BigInt>,
{
    let diff = BigInt::mod_sub(x2.borrow(), x1.borrow(), m2.borrow());
    //  let mut diff = (x2.borrow() - x1.borrow()) % m2.borrow();
    //  if NumberTests::is_negative(&diff) {
    //      diff += m2.borrow();
    //  }
    let u = (diff * m1inv.borrow()) % m2.borrow();
    x1.borrow() + (u * m1.borrow())
}

/// Extract randomness component of a zero ciphertext.
pub fn extract_nroot(dk: &DecryptionKey, z: &BigInt) -> BigInt {
    let dk_n = &dk.p * &dk.q;

    let dk_pinv = BigInt::mod_inv(&dk.p, &dk.q).unwrap();
    let dk_qminusone = &dk.q - BigInt::one();
    let dk_pminusone = &dk.p - BigInt::one();

    let dk_phi = &dk_pminusone * &dk_qminusone;
    let dk_dn = BigInt::mod_inv(&dk_n, &dk_phi).unwrap();
    let (dk_dp, dk_dq) = crt_decompose(dk_dn, &dk_pminusone, &dk_qminusone);
    let (zp, zq) = crt_decompose(z, &dk.p, &dk.q);

    let rp = BigInt::mod_pow(&zp, &dk_dp, &dk.p);
    let rq = BigInt::mod_pow(&zq, &dk_dq, &dk.q);

    crt_recombine(rp, rq, &dk.p, &dk.q, &dk_pinv)
}

#[cfg(test)]
mod tests {

    use std::{clone};

    use super::*;

    extern crate serde_json;

    fn test_keypair_3200() -> Keypair {
        let p = BigInt::from_str_radix("20281621300639627520061704612553675569129475701162915735443847452704010294854490615191445425491621060868704137857823110082866640910406376158908550583294587996651055202772183214436510697153525654830245418544179606818157369892609764669860524050455744145493742462418781020330135258051790837053950128334738795045397171392572990766393702461382172009164863772211415054786059693711230839880339837904168321762151021583593863976870541730114016474044474004057221695196831978737226259399442433", 10).unwrap();
        let q = BigInt::from_str_radix("36137454955066613001257149241931588157760821370454077050376965040985536137468687062895203562271275252972779549222406762541244388910525522670423521574507031923758814960764355532806192961090064889889854672398277038378498742975514491365518276886569155389523062630298572442411832804138198813840327919454459299103674564268525558322462458590533629625285901972339606857405699406818258169733678221529164197033077577288255522902885786784320984547041758098706185359253200770668798658487112651", 10).unwrap();
        let y = BigInt::from_str_radix("1915623270518020016087723134191390554957068633095611765031175686025381437088168998108074397611794973602624601696127770220989342193301315722145095703305352107434956757047128857388513458210712814204894604827766411351258662969279428982293714227276612016803064872080038837451784414966486738231515474106665986046142584589476549952905969229682011365289876149487629348072280569532741053776611473178063352127140259941645065449909279081066186680453956329775186930296334654100230121205968197429539376536663234469326365577779324876538548880654583281616450361831722417009592811280680577127731929590758611873873033150834969613451381919631157585320647481884413509344131935743073742480314460282068724196246991034228846435975963034034540342228387841112093448293050449466962043280627990925877724323682465683425536593972806283442306845048099373498973120691688918270730933882484628890756261281518030580742629578649700155751287201357378810344721173397544504575474512526335424525818483", 10).unwrap();
        let k: usize = 769;
        let h = BigInt::from_str_radix("111997238566815918049237879764091942014291280749219774798178360032450824586183615195390744805695070555861705243941052507919795985605746367670475187510487483812612076558104133863687981641438265018176658419866957472915789523922289640706641308263651973828110988995844851878636876994120160521456670565636282129710197269206685482079921586807685562775675072295641534821311496279127069034504740863094230586581768121218463593688187468337992197240301272175396149540537743327837836017509319657474118312943941182996145390201159571064162437315286792000789479331523398419685385499799964161111789222548807119234701131748164876963332123538322818911498057065515026308777607231265509620920896159815349072678853305233424596350967599801514768049174754291961211774855096844494261531970139207851039803207008567307964469483112937752071387618876349037356719328156269502957894250530635922832654734776571369041709049219564346654202072011829824472555646719709196373497802149536638567664952", 10).unwrap();
        Keypair { p, q, y, k, h}
    }

    fn test_keypair() -> Keypair {
        let p = BigInt::from_str_radix("310419134961011430246425433080716923193694364914810708653872001771278973091194331176489120898832656594845333367170144033853763346988099207847577502099861741848751476941262034622684462765202390060731362005845175553943453793562162717552618915657401805075016996239721728473149879877655472164770077899487112162556837111489100964634234163406210996744338835038262468375311386995543193184748230181636701020467748509658927173148471820746927393813790470608979176437335032688134366650212625422911461821275383131118805402057801240244774831362416836609", 10).unwrap();
        let q = BigInt::from_str_radix("684759760503352406268308639922558605893221362404024591415665467170396512511454553522528322971260908754004478019428733082588541485611524605476342001076014804820805497022635583996547549507318367391733286449443634996404893362337633273744914934481567068962488535842609316769237619977545848964400923277297385695591929069587603450185759373950083887742911009484715502477162056713639327799484506465504124675432649882025554077373625466249723323500421850119403162058173490424488303745037611783992259372920782081374603742146850689891175699257382463223", 10).unwrap();
        let y = BigInt::from_str_radix("903024781866963197176286978661855052240975567724187751661549220746302557967445487559445988824340345290891103221722956725167788805064927826943398268816125890837056435105467959458691946161868042624547585836294972503895740268107363154356949792342614862403863765463188170657609446574924007502735822953630819973781846691111708142974933070053675316056398781287518293139684950663466550482292780443333382142661128599981516893142333529953321356754638601604550289689327343452316319879237604429852805477480988172062356750422952825628232268988269831253398134601345223003205986682820366806432434291836274831073972393601940830621935704108422842068117463951678664517072063927333373883055942475347384694542072289266254780315978751734913211409313716832633699118536022394134304455225948715492928245763927126090772865070456678386658411225934392154068929255243776046134067061493690929911555487863347720109039710869331932745037822140414969448358608353655536284123062147897217220680702944381963653531135165611756495492253104853478711319970167472383078477877055251465938820593839490400562060896150770487", 10).unwrap();
        let k: usize = 769;
        let h = BigInt::from_str_radix("131967560873043850961671098196455621794212606999274097378984406529201310146677580265152577638980082903616400524452387176679584199076311512976671931730937125093233609804027496712615809799125180993956111988463737491439292917414927103865549936580307126585398704109755205746199459108122796939454206602299772017177546809725000768598584931180952769954914264667451285720248638963625742373110244235586195979054169156832017757783658992352307189791010615072478159982398286562325605311190879270543297550566776395338534889786081261914111807420244788259770812639439194191132353602345995238522738404268664571596589715478881649215939947871021008059193962503811848412113980225349599217744938868117347461485769218109408466784635240353748798233917610667361268507658595662058892270642962524725145839722976477208086911527709791015240202246384030707018044950694761477257117262157008545758739554209623721477344979933587128320071855419007330914570276806035724147922170644067676780449449413307692830332313826656192198212683487856252005684937888933859827397807195311103751009617494367210479153338658089526", 10).unwrap();
        Keypair { p, q, y, k, h}
    }

    #[test]
    fn test_correct_encryption_decryption() {

        // let (ek, dk) = test_keypair().keys();
        // let (ek, dk) = JoyeLibert::keypair_with_modulus_size(3588,769).keys();
        let (ek, dk) = JoyeLibert::keypair_with_modulus_size_modified(3588,769).keys();
        // let (ek, dk) = JoyeLibert::keypair_safe_primes_with_modulus_size(3590,768).keys();
        // println!("{:?}", ek.h.to_str_radix(10));

        println!("ek.p\n {:?}", dk.p);
        println!("ek.q\n {:?}", dk.q);
        println!("ek.y\n {:?}", ek.y);
        println!("ek.h\n {:?}", ek.h);

        // println!("ek.n\n bit {:?}", ek.n.bit_length());
        // println!("ek.y bit {:?}", ek.y.bit_length());
        // println!("ek.h bit {:?}", ek.h.bit_length());

        let p = RawPlaintext::from(BigInt::from(16));
        let c = JoyeLibert::encrypt(&ek, p.clone());

        let s = 15;

        let mut TB: HashMap<BigInt, u32> = HashMap::new();
        let mut TD: Vec<BigInt> =  vec![BigInt::new(); dk.k / s*(2_usize.pow(s as u32))]; // (0..n).map(|i| &TD[i]).collect();
        let mut dt = DecryptionTable::default();
        JoyeLibert::precom_table_with_size(&dk, &c, &mut dt, s);

        // info!("dt size{:?}", size_of_val(_))


        let recovered_p = JoyeLibert::decrypt(&dk, &c, &mut dt);
        info!("{:?}", recovered_p);
        assert_eq!(recovered_p, p);
    }

    #[test]
    fn test_correct_total() {
        // let mut f2 = OpenOptions::new().append(true).open("jl_3200_origin.csv").expect("cannot open file");
        let mut f2 = OpenOptions::new().append(true).open("jl_0226 mod.csv").expect("cannot open file");
        // let mut f2 = OpenOptions::new().append(true).open("jl_3588.csv").expect("cannot open file");
        
        // let (ek, dk) = test_keypair_3200().keys();
        let (ek, dk) = test_keypair().keys();
        
        // // let (ek, dk) = JoyeLibert::keypair_precom_770().keys();
        // // let (ek, dk) = JoyeLibert::keypair_with_modulus_size(3200,770).keys();
        // // let (ek, dk) = JoyeLibert::keypair_with_modulus_size(3590,770).keys();
        // // println!("{:?}", ek.h.to_str_radix(10));

        // println!("ek.p\n {:?}", dk.p);
        // println!("ek.q\n {:?}", dk.q);
        // println!("ek.y\n {:?}", ek.y);
        // println!("ek.h\n {:?}", ek.h);




        // println!("ek.n\n bit {:?}", ek.n.bit_length());
        // println!("ek.y bit {:?}", ek.y.bit_length());
        // println!("ek.h bit {:?}", ek.h.bit_length());
        let mut p_origin = BigInt::sample(ek.k);
        let p = RawPlaintext::from(p_origin.clone());
        let c = JoyeLibert::encrypt(&ek, p.clone());

        f2.write_all(format!("\nenc\n").as_bytes()).expect("write failed");
        for _ in 0..1000 { 
            let start_time = Instant::now();
            let c = JoyeLibert::encrypt(&ek, p.clone());
            let end_time = Instant::now();
            let elapsed_time = end_time.duration_since(start_time);   
            println!("jl enc: {:?}", elapsed_time);
            f2.write_all(format!("\n{:?},", elapsed_time.as_micros()).as_bytes()).expect("write failed");
        }
            let r_origin = BigInt::sample(256);
            let r = RawPlaintext::from(&r_origin);

            let m2 = BigInt::mod_pow(&p_origin,&r.clone().0.into_owned(), &ek.n);
            let c2 = JoyeLibert::mul(&ek, c.clone(), r.clone()); //RawCiphertext::from(BigInt::pow(&r,&c.clone().0.into_owned(), &ek.n));

        return;

        f2.write_all(format!("\nsmul\n").as_bytes()).expect("write failed");
        for _ in 0..1000 { 
            let start_time = Instant::now();
            let c2 = JoyeLibert::mul(&ek, c.clone(), r.clone()); //RawCiphertext::from(BigInt::pow(&r,&c.clone().0.into_owned(), &ek.n));
            let end_time = Instant::now();
            let elapsed_time = end_time.duration_since(start_time);   
            println!("jl smul: {:?}", elapsed_time);
            f2.write_all(format!("\n{:?},", elapsed_time.as_micros()).as_bytes()).expect("write failed");
        }

        let s = 13;
        let mut TB: HashMap<BigInt, u32> = HashMap::new();
        let mut TD: Vec<BigInt> =  vec![BigInt::new(); dk.k.div_ceil(17)*(2_usize.pow(s as u32))]; // (0..n).map(|i| &TD[i]).collect();
        let mut dt = DecryptionTable::default();
        let start_time = Instant::now();
        JoyeLibert::precom_table_with_size(&dk, &c, &mut dt, s);
        let end_time = Instant::now();
        let elapsed_time = end_time.duration_since(start_time);   
        println!("jl precom time: {:?}", elapsed_time);

        // info!("s={:?} -> dt size{:?}", s, mem::size_of_val(&dt));
        // unsafe {
        //     info!("s={:?} -> dt.TB size {:?}", s, heapsize::heap_size_of(&dt.TB));
        // }
        // info!("s={:?} -> dt.TD size {:?}", s, mem::size_of_val(&*dt.TD));
        // info!("s={:?} -> dt.TD size{:?}", s, dt.TD[0].bit_length());
        // JoyeLibert::precom_table(&dk, &c, &mut dt);
        
        f2.write_all(format!("\ns=13\n").as_bytes()).expect("write failed");
        for _ in 0..1000 {
            let start_time = Instant::now();
            let recovered_p = JoyeLibert::decrypt(&dk, &c2, &mut dt);
            let end_time = Instant::now();
            let elapsed_time = end_time.duration_since(start_time);   
            println!("jl dec: {:?}", elapsed_time);
            f2.write_all(format!("{:?},\n", elapsed_time.as_micros()).as_bytes()).expect("write failed");
        }
        

        let s = 14;
        // let mut TB: HashMap<BigInt, u32> = HashMap::new();
        // let mut TD: Vec<BigInt> =  vec![BigInt::new(); dk.k.div_ceil(s)*(2_usize.pow(s as u32))]; // (0..n).map(|i| &TD[i]).collect();
        // let mut dt = DecryptionTable::default();
        let start_time = Instant::now();
        JoyeLibert::precom_table_with_size(&dk, &c, &mut dt, s);
        let end_time = Instant::now();
        let elapsed_time = end_time.duration_since(start_time);   
        println!("jl precom time: {:?}", elapsed_time);

        f2.write_all(format!("\ns=14\n").as_bytes()).expect("write failed");
        for _ in 0..1000 {
            let start_time = Instant::now();
            let recovered_p = JoyeLibert::decrypt(&dk, &c2, &mut dt);
            let end_time = Instant::now();
            let elapsed_time = end_time.duration_since(start_time);   
            println!("jl dec: {:?}", elapsed_time);
            f2.write_all(format!("{:?},\n", elapsed_time.as_micros()).as_bytes()).expect("write failed");
        }

        let s = 15;
        // let mut TB: HashMap<BigInt, u32> = HashMap::new();
        // let mut TD: Vec<BigInt> =  vec![BigInt::new(); dk.k.div_ceil(s)*(2_usize.pow(s as u32))]; // (0..n).map(|i| &TD[i]).collect();
        // let mut dt = DecryptionTable::default();
        let start_time = Instant::now();
        JoyeLibert::precom_table_with_size(&dk, &c, &mut dt, s);
        let end_time = Instant::now();
        let elapsed_time = end_time.duration_since(start_time);   
        println!("jl precom time: {:?}", elapsed_time);

        f2.write_all(format!("\ns=15\n").as_bytes()).expect("write failed");
        for _ in 0..1000 {
            let start_time = Instant::now();
            let recovered_p = JoyeLibert::decrypt(&dk, &c2, &mut dt);
            let end_time = Instant::now();
            let elapsed_time = end_time.duration_since(start_time);   
            println!("jl dec: {:?}", elapsed_time);
            f2.write_all(format!("{:?},\n", elapsed_time.as_micros()).as_bytes()).expect("write failed");
        }


        // let s = 16;
        // let mut TB: HashMap<BigInt, u32> = HashMap::new();
        // let mut TD: Vec<BigInt> =  vec![BigInt::new(); dk.k.div_ceil(s)*(2_usize.pow(s as u32))]; // (0..n).map(|i| &TD[i]).collect();
        // let mut dt = DecryptionTable::default();
        let start_time = Instant::now();
        JoyeLibert::precom_table_with_size(&dk, &c, &mut dt, s);
        let end_time = Instant::now();
        let elapsed_time = end_time.duration_since(start_time);   
        println!("jl precom time: {:?}", elapsed_time);

        f2.write_all(format!("\ns=16\n").as_bytes()).expect("write failed");
        for _ in 0..1000 {
            let start_time = Instant::now();
            let recovered_p = JoyeLibert::decrypt(&dk, &c2, &mut dt);
            let end_time = Instant::now();
            let elapsed_time = end_time.duration_since(start_time);   
            println!("jl dec: {:?}", elapsed_time);
            f2.write_all(format!("{:?},\n", elapsed_time.as_micros()).as_bytes()).expect("write failed");
        }

        let s = 17;
        // let mut TB: HashMap<BigInt, u32> = HashMap::new();
        // let mut TD: Vec<BigInt> =  vec![BigInt::new(); dk.k.div_ceil(s)*(2_usize.pow(s as u32))]; // (0..n).map(|i| &TD[i]).collect();
        // let mut dt = DecryptionTable::default();
        let start_time = Instant::now();
        JoyeLibert::precom_table_with_size(&dk, &c, &mut dt, s);
        let end_time = Instant::now();
        let elapsed_time = end_time.duration_since(start_time);   
        println!("jl precom time: {:?}", elapsed_time);

        f2.write_all(format!("\ns=17\n").as_bytes()).expect("write failed");

        for _ in 0..1000 {
            let start_time = Instant::now();
            let recovered_p = JoyeLibert::decrypt(&dk, &c2, &mut dt);
            let end_time = Instant::now();
            let elapsed_time = end_time.duration_since(start_time);   
            println!("jl dec: {:?}", elapsed_time);
            f2.write_all(format!("{:?},\n", elapsed_time.as_micros()).as_bytes()).expect("write failed");
        }

        

        let k_exp = BigInt::ui_pow_ui(2, ek.k as u32);

        // info!("r: {:?}", r.clone().0.into_owned());
        // info!("p_origin: {:?}", p_origin);
        // info!("recovered_p: {:?}", recovered_p);
        info!("c2: {:?}", c2);
        // info!("recovered_p_into_owned: {:?}", recovered_p.clone().0.into_owned());
        // info!("p^r % 2^k: {:?}", BigInt::mod_pow(&p_origin, &r_origin, &k_exp));
        info!("k_exp: {:?}", k_exp);
        // assert!( recovered_p = r* p);
        // assert_eq!(recovered_p.0.into_owned(), (p_origin * r_origin % ek.n) % k_exp);
    }


    // // #[test]
    // // fn test_correct_opening() {
    // //     let (ek, dk) = test_keypair().keys();

    // //     let c = Paillier::encrypt(&ek, RawPlaintext::from(BigInt::from(10)));
    // //     let (m, r) = Paillier::open(&dk, &c);
    // //     let d = Paillier::encrypt_with_chosen_randomness(&ek, m, &r);
    // //     assert_eq!(c, d);
    // // }

    // #[test]
    // fn test_correct_addition() {
    //     let (ek, dk) = test_keypair().keys();

    //     let m1 = RawPlaintext::from(BigInt::from(10));
    //     let c1 = JoyeLibert::encrypt(&ek, m1);
    //     let m2 = RawPlaintext::from(BigInt::from(20));
    //     let c2 = JoyeLibert::encrypt(&ek, m2);

    //     let c = JoyeLibert::add(&ek, c1, c2);
    //     let m = JoyeLibert::decrypt(&dk, c);
    //     assert_eq!(m, BigInt::from(30).into());
    // }

    // #[test]
    // fn test_correct_addition_from_plaintext() {
    //     let (ek, dk) = test_keypair().keys();

    //     let m1 = RawPlaintext::from(BigInt::from(2).pow(120));
    //     let c1 = JoyeLibert::encrypt(&ek, m1);
    //     let m2 = RawPlaintext::from(BigInt::from(2).pow(120));
    //     let c = JoyeLibert::add(&ek, c1, m2);
    //     let m = JoyeLibert::decrypt(&dk, c);
    //     assert_eq!(m, BigInt::from(2).pow(121).into());
    // }

    // #[test]
    // fn correct_multiplication() {
    //     let (ek, dk) = test_keypair().keys();

    //     let m1 = RawPlaintext::from(BigInt::from(10));
    //     let c1 = JoyeLibert::encrypt(&ek, m1);
    //     let m2 = RawPlaintext::from(BigInt::from(20));

    //     let c = JoyeLibert::mul(&ek, c1, m2);
    //     let m = JoyeLibert::decrypt(&dk, c);
    //     assert_eq!(m, BigInt::from(200).into());
    // }

    // #[test]
    // fn test_correct_keygen() {
    //     let (ek, dk): (EncryptionKey, _) = JoyeLibert::keypair_with_modulus_size(3072, 768).keys();

    //     let m = RawPlaintext::from(BigInt::from(10));
    //     let c = JoyeLibert::encrypt(&ek, m.clone()); // TODO avoid clone

    //     let recovered_m = JoyeLibert::decrypt(&dk, c);
    //     assert_eq!(recovered_m, m);
    // }

    // #[test]
    // fn test_key_serialization() {
    //     let (ek, dk) = test_keypair().keys();

    //     let ek_serialized = serde_json::to_string(&ek).unwrap();
    //     let ek_recovered: EncryptionKey = serde_json::from_str(&ek_serialized).unwrap();
    //     assert_eq!(ek, ek_recovered);

    //     let dk_serialized = serde_json::to_string(&dk).unwrap();
    //     let dk_recovered: DecryptionKey = serde_json::from_str(&dk_serialized).unwrap();
    //     assert_eq!(dk, dk_recovered);
    // }

    // #[test]
    // fn test_failing_deserialize() {
    //     let illformatted = "{\"n\":\"12345abcdef\"}";

    //     let result: Result<EncryptionKey, _> = serde_json::from_str(&illformatted);
    //     assert!(result.is_err())
    // }
}
