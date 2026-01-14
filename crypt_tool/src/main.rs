extern crate aes_gcm;
extern crate aes_siv;
extern crate base64;
extern crate clap;
extern crate getrandom;
extern crate hex;
extern crate rand;
extern crate sha2;
extern crate x25519_dalek;
extern crate curve25519_dalek;
extern crate ed25519_dalek;

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use aes_siv::siv::Aes128Siv;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use clap::{Parser, Subcommand};
use rand::RngCore;
use std::convert::TryInto;
use sha2::Digest;

#[derive(Parser)]
#[command(author, version, about)]
struct Cli {
    #[clap(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Rand(RandArgs),
    GenerateKey(GenerateKeyArgs),
    Encrypt(EncryptArgs),
    Decrypt(EncryptArgs),
    EncryptDstackEnv(EncryptDstackEnvArgs),
    DecryptDstackEnv(DecryptDstackEnvArgs),
}

#[derive(Parser)]
struct RandArgs {
    #[arg(short = 'n', long, default_value_t = 32)]
    bytes: usize,
}

#[derive(Parser)]
struct GenerateKeyArgs {
    #[arg(short = 's', long)]
    seed: String,
}

#[derive(Parser)]
struct EncryptArgs {
    #[arg(short = 's', long)]
    seed: String,
    #[arg(short = 'd', long)]
    data: String,
    #[arg(short = 'p', long)]
    pubkey: String,
}

#[derive(Parser)]
struct EncryptDstackEnvArgs {
    #[arg(short = 'p', long)]
    pubkey: String,
    #[arg(short = 'd', long)]
    data: String,
}

#[derive(Parser)]
struct DecryptDstackEnvArgs {
    #[arg(short = 'k', long)]
    privkey: String,
    #[arg(short = 'd', long)]
    data: String,
}

fn generate_sk(seed: &String) -> x25519_dalek::StaticSecret {
    let buf = match hex::decode(seed) {
        Ok(buf) => buf,
        Err(e) => {
            panic!("bad key seed: {}", e);
        }
    };

    let mut sha256 = sha2::Sha256::new();
    sha256.update(buf);

    let buf: [u8; 32] = sha256.finalize().into();
    x25519_dalek::StaticSecret::from(buf)
}

fn sk_to_pk(sk: &x25519_dalek::StaticSecret) -> x25519_dalek::PublicKey {
    x25519_dalek::PublicKey::from(sk)
}

fn read_pk(pubkey: &String) -> x25519_dalek::PublicKey {
    match hex::decode(pubkey) {
        Ok(d) => {
            let arr: [u8; 32] = d.try_into().expect("wrong pubkey size");
            x25519_dalek::PublicKey::from(arr)
        }
        Err(e) => {
            panic!("bad pubkey: {}", e);
        }
    }
}

fn read_blob(data: &String) -> Vec<u8> {
    match hex::decode(data) {
        Ok(d) => d,
        Err(e) => {
            panic!("bad data: {}", e);
        }
    }
}

fn dh_get_key(args: &EncryptArgs) -> Aes128Siv {
    let sk = generate_sk(&args.seed);
    let pk = read_pk(&args.pubkey);

    let shared_secret = sk.diffie_hellman(&pk);
    Aes128Siv::new(shared_secret.to_bytes().into())
}


mod sss {


    use rand::rngs::OsRng;
    use rand::RngCore;
    use sha2::Digest;
    use std::collections::{HashMap, HashSet};

    use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
    use curve25519_dalek::edwards::EdwardsPoint;
    use curve25519_dalek::scalar::Scalar;
    use curve25519_dalek::traits::{Identity, IsIdentity};

    use ed25519_dalek::Signer;
    use Aes256Gcm;
    use aes_gcm::KeyInit;
    use aes_gcm::aead::Aead;
    use std::convert::TryInto;

    struct ActorPub
    {
        pub moniker: String,
        pub pubkey: EdwardsPoint,
    }

    impl ActorPub
    {
        pub fn create(moniker: &str, sk: &Scalar) -> ActorPub {
            ActorPub {
                moniker: String::from(moniker),
                pubkey: sk * &ED25519_BASEPOINT_POINT
            }
        }

        pub fn create_rnd(moniker: &str) -> (Scalar, ActorPub) {
            let mut rng = OsRng;
            let sk = Scalar::random(&mut rng);
            (sk, Self::create(moniker, &sk))
        }
    }

    struct Quorum
    {
        pub actors: Vec<ActorPub>,
    }


    impl ActorPub
    {
        pub fn get_x_raw(moniker: &str) -> Scalar
        {
            let mut hasher = sha2::Sha256::new();
            hasher.update("actor-");
            hasher.update(moniker);

            let res = hasher.finalize();
            Scalar::from_bytes_mod_order(res.into())
        }

        pub fn get_x(&self) -> Scalar
        {
            Self::get_x_raw(&self.moniker)
        }

        pub fn get_coeff(&self, x: &Scalar, quorum: &Quorum) -> Scalar
        {
            let mut nom = Scalar::from(1u8);
            let mut denom = nom;

            let x_my: Scalar = self.get_x();


            for i in 0..quorum.actors.len() {
                let x_other: Scalar = quorum.actors[i].get_x();
                if x_other != x_my {
                    nom *= *x - x_other;
                    denom *= x_my - x_other;
                }
            }

            nom * denom.invert()
        }
    }

    impl Quorum
    {
        fn evaluate_pub(&self, x: &Scalar) -> EdwardsPoint {
            let mut res = EdwardsPoint::identity();
    
            for i in 0..self.actors.len() {
                let actor = &self.actors[i];
                let k = actor.get_coeff(x, self);

                res += k * actor.pubkey;
            }

            res
        }

        fn get_partial_key_by_idx(&self, x: &Scalar, my_sk: &Scalar, my_idx: usize) -> Scalar
        {
            let me = &self.actors[my_idx];
            let k = me.get_coeff(x, self);
            my_sk * k
        }

        fn get_partial_key_by_moniker(&self, x: &Scalar, my_sk: &Scalar, my_moniker: &str) -> Option<Scalar>
        {
            for i in 0..self.actors.len() {
                let actor = &self.actors[i];
                if actor.moniker == my_moniker {
                    return Some(self.get_partial_key_by_idx(x, my_sk, i));
                }
            }
            None
        }
    }

    fn ed25519_challenge_scalar(r_bytes: &[u8; 32], a_bytes: &[u8; 32], msg: &[u8]) -> Scalar {
        let mut h = sha2::Sha512::new();
        h.update(r_bytes);
        h.update(a_bytes);
        h.update(msg);
        let out = h.finalize(); // 64 bytes

        let mut wide = [0u8; 64];
        wide.copy_from_slice(&out);

        Scalar::from_bytes_mod_order_wide(&wide)
    }

    pub fn sign_partial_ex(my_sk: &Scalar, my_nonce: &Scalar, total_pubkey: &EdwardsPoint, total_nonce_bytes: &[u8;32], msg: &[u8]) -> Scalar {

        let e = ed25519_challenge_scalar(
            total_nonce_bytes,
            &total_pubkey.compress().to_bytes(),
            msg);

        my_nonce + my_sk * e
    }

    pub fn sign_partial(my_sk: &Scalar, my_nonce: &Scalar, total_pubkey: &EdwardsPoint, total_nonce: &EdwardsPoint, msg: &[u8]) -> ([u8;32], Scalar) {

        let nonce_bytes = total_nonce.compress().to_bytes();
        let my_sig = sign_partial_ex(my_sk, my_nonce, total_pubkey, &nonce_bytes, msg);
        (nonce_bytes, my_sig)
    }


    pub fn sign_with_scalar_random_nonce(sk: &Scalar, msg: &[u8]) -> [u8; 64] {
        let mut rng = OsRng;

        // 1) random nonce scalar r
        let my_nonce = Scalar::random(&mut rng);
        let total_nonce = &my_nonce * ED25519_BASEPOINT_POINT;
        let total_pubkey = sk * ED25519_BASEPOINT_POINT;

        let (nonce_bytes, s) = sign_partial(sk, &my_nonce, &total_pubkey, &total_nonce, msg);

        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&nonce_bytes);
        sig[32..].copy_from_slice(&s.to_bytes());
        sig
    }

    pub fn dh_symmetric_key(
        my_scalar: &Scalar,
        peer_pub: &EdwardsPoint,
    ) -> Aes256Gcm
    {
        // assuming peer_pub already was validated (valid EC point)
        let shared = my_scalar * peer_pub;
        let ikm = shared.compress().to_bytes();        

        // TODO: use proper HKDF
        let key = aes_gcm::Key::<Aes256Gcm>::from_slice(&ikm);
        Aes256Gcm::new(key)
    }


    pub fn dh_encrypt(
        my_scalar: &Scalar,
        peer_pub: &EdwardsPoint,
        plaintext: &[u8],
    ) -> Vec<u8> {

        let cipher = dh_symmetric_key(my_scalar, peer_pub);

        let mut iv_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut iv_bytes);
        let nonce = aes_siv::aead::Nonce::from_slice(&iv_bytes);

        let ciphertext = cipher.encrypt(nonce, plaintext).unwrap();

        let mut final_blob = Vec::new();
        final_blob.extend_from_slice(&iv_bytes);
        final_blob.extend_from_slice(&ciphertext);

        final_blob
    }

    pub fn dh_decrypt(
        my_scalar: &Scalar,
        peer_pub: &EdwardsPoint,
        final_blob: &[u8],
    ) -> Option<Vec<u8>> {

            let cipher = dh_symmetric_key(my_scalar, peer_pub);
        
            let iv_bytes: [u8; 12] = match final_blob[0..12].try_into() {
                Ok(x) => x,
                Err(_) => {
                    return None;
                }

            };

            let ciphertext = &final_blob[12..];

            let nonce = aes_siv::aead::Nonce::from_slice(&iv_bytes);
            match cipher.decrypt(nonce, ciphertext) {
                Ok(x) => Some(x),
                Err(_) => None,
            }
    }


    pub struct CommonState
    {
        pub_coeffs: Vec<EdwardsPoint>,
    }

    impl CommonState
    {
        fn evaluate_at(&self, x: &Scalar) -> EdwardsPoint {
            
            let mut x_pwr = *x;
            let mut res = self.pub_coeffs[0];
            
            for j in 1..self.pub_coeffs.len() {
                res += self.pub_coeffs[j] * x_pwr;
                x_pwr *= x;
            }

            res
        }
    }

    pub struct InitPubData {
        pub_coeffs: Vec<ed25519_dalek::PublicKey>,
        pops: Vec<ed25519::Signature>,
    }

    impl InitPubData
    {
        pub fn test(&self) -> Result<(), ()> {

            if self.pub_coeffs.len() != self.pops.len() {
                return Err(());
            }

            for i in 0..self.pub_coeffs.len() {
                let pubkey = &self.pub_coeffs[i];
                let pop = &self.pops[i];

                match pubkey.verify_strict(&[], &pop) {
                    Ok(_) => {},
                    Err(_) => {
                        return Err(());
                    }
                }
            }

            Ok(())
        }
    }

    pub struct State
    {
        my_seed: [u8;32],
        my_moniker: String,

        shared: Option<CommonState>,

        my_share: Option<Scalar>,
    }

    impl State
    {
        fn generate_init_key_raw(&self, m: usize, i: usize) -> ed25519_dalek::SecretKey {
            let mut h = sha2::Sha256::new();
            h.update(b"init-key");
            h.update(self.my_seed);
            h.update(&m.to_le_bytes());
            h.update(&i.to_le_bytes());
            let key_material: [u8;32] = h.finalize().into();

            ed25519_dalek::SecretKey::from_bytes(&key_material).unwrap()
        }

        fn secret_key_to_scalar(sk: &ed25519_dalek::SecretKey) -> Scalar {
            // 1. Get the 32-byte seed
            let seed = sk.as_bytes();

            // 2. Hash with SHA-512
            let h = sha2::Sha512::digest(seed);

            // 3. Clamp per Ed25519 rules
            let mut a_bytes = [0u8; 32];
            a_bytes.copy_from_slice(&h[..32]);
            a_bytes[0]  &= 248;
            a_bytes[31] &= 63;
            a_bytes[31] |= 64;

            // 4. Convert to scalar (mod ℓ)
            Scalar::from_bytes_mod_order(a_bytes)
        }

        pub fn generate_keys(&self, m: usize) -> InitPubData
        {
            let mut res = InitPubData {
                pub_coeffs: Vec::new(),
                pops: Vec::new(),
            };

            for i in 0..m {

                let sk = self.generate_init_key_raw(m, i);
                let pk = ed25519_dalek::PublicKey::from(&sk);
                let kp = ed25519_dalek::Keypair {
                    secret: sk,
                    public: pk
                };

                println!("generated key: {}", hex::encode(kp.public.to_bytes()));

                res.pub_coeffs.push(kp.public);
                res.pops.push(kp.sign(&[]));

            }

            res

        }

        fn get_my_keys(&self, m: usize) -> Vec<Scalar> {
            let mut sks = Vec::new();

            for j in 0..m {
                let sk = self.generate_init_key_raw(m, j);
                let sc = Self::secret_key_to_scalar(&sk);
                sks.push(sc);
            }
            sks
        }

        fn calculate_partial_at(x: &Scalar, sks: &Vec<Scalar>) -> Scalar
        {
            let mut x_pwr = *x;
            let mut res = sks[0];
            
            for j in 1..sks.len() {
                res += sks[j] * x_pwr;
                x_pwr *= *x;
            }
            res
        }

        fn init_common(&mut self, m: usize, all_datas: &HashMap<String, InitPubData>) -> Result<HashMap<String, Vec<u8>>, ()> {

            if let None = all_datas.get(&self.my_moniker) {
                return Err(()); // I'm not a part of the quorum!
            }

            let sks = self.get_my_keys(m);

            let mut common = CommonState {
                pub_coeffs: Vec::new(),
            };

            for j in 0..m {
                let pk = sks[j] * &ED25519_BASEPOINT_POINT;
                common.pub_coeffs.push(pk);
            }

            let mut res = HashMap::new();

            for (moniker, data) in all_datas.iter() {

                if data.pub_coeffs.len() != m {
                    return Err(());
                }

                if data.test().is_err() {
                    return Err(());
                }

                if *moniker == self.my_moniker {
                    continue;
                }

                // add contribution
                let mut peer_pk = None;

                for j in 0..m {
                    let pubkey = data.pub_coeffs[j];
                    let pk = curve25519_dalek::edwards::CompressedEdwardsY(pubkey.to_bytes()).decompress().unwrap();

                    common.pub_coeffs[j] += pk;

                    if j == 0 {
                        peer_pk = Some(pk);
                    }
                }

                let encrypted_share = {
                    
                    let x = ActorPub::get_x_raw(moniker);
                    let partial_share = Self::calculate_partial_at(&x, &sks);

                    println!("{} share for {}: {}", self.my_moniker, moniker, hex::encode(&partial_share.to_bytes()));

                    dh_encrypt(&sks[0], &peer_pk.unwrap(), &partial_share.to_bytes())

                };

                res.insert(moniker.clone(), encrypted_share);
            }

            for j in 0..m {
                let pk = &common.pub_coeffs[j];
                println!("common coeff {}: {}", j, hex::encode(pk.compress().to_bytes()));
            }

            self.shared = Some(common);



            Ok(res)
        }

        pub fn import_shares(&mut self, all_datas: &HashMap<String, InitPubData>, all_partial_shares: &HashMap<String, HashMap<String, Vec<u8>>>) -> Result<(), ()> {

            let sh = self.shared.as_ref().unwrap();
            let m = sh.pub_coeffs.len();
            
            let sks = self.get_my_keys(m);
            let my_x = ActorPub::get_x_raw(&self.my_moniker);
            let mut my_y = Self::calculate_partial_at(&my_x, &sks);

            for (moniker, data) in all_datas.iter() {
                if *moniker == self.my_moniker {
                    continue;
                }

                let partial_shares = match all_partial_shares.get(moniker) {
                    Some(x) => x,
                    None => {
                        return Err(()); // peer's shares are missing
                    }
                };

                let my_share = match partial_shares.get(&self.my_moniker) {
                    Some(x) => x,
                    None => {
                        return Err(()); // no share for me
                    }
                };

                let pk = curve25519_dalek::edwards::CompressedEdwardsY(data.pub_coeffs[0].to_bytes()).decompress().unwrap();
                let plaintext = match dh_decrypt(&sks[0], &pk, my_share)
                {
                    Some(x) => x,
                    None => {
                        return Err(());
                    }
                };

                let y_bytes: [u8;32] = match plaintext.as_slice().try_into() {
                    Ok(x) => x,
                    Err(_) => {
                        return Err(());
                    }
                };

                my_y += Scalar::from_bytes_mod_order(y_bytes);


            }

            // verify

            let diff = sh.evaluate_at(&my_x) - my_y * &ED25519_BASEPOINT_POINT;
            if !diff.is_identity() {
                println!("{} share incorrect", self.my_moniker);
                return Err(());
            }

            self.my_share = Some(my_y);
            println!("{} share: {}", self.my_moniker, hex::encode(self.my_share.unwrap().as_bytes()));

            Ok(())
        }

        pub fn get_coeff(&self, x: &Scalar, quorum: &HashSet<String>) -> Option<Scalar>
        {
            let sh = self.shared.as_ref().unwrap();
            let m = sh.pub_coeffs.len();
            if m != quorum.len() {
                return None;
            }

            let pt_tst = sh.evaluate_at(x);
            println!("{} shared_pubkey = {}", self.my_moniker, hex::encode(pt_tst.compress().as_bytes()));

            let mut nom = Scalar::from(1u8);
            let mut denom = nom;

            let x_my: Scalar = ActorPub::get_x_raw(&self.my_moniker);
            let mut is_part = false;

            for moniker in quorum.iter() {
                if *moniker == self.my_moniker {
                    is_part = true;
                } else {
                    let x_other: Scalar = ActorPub::get_x_raw(moniker);
                    nom *= *x - x_other;
                    denom *= x_my - x_other;
                }
            }

            if is_part {
                Some(nom * denom.invert())
            } else {
                None
            }
        }


        pub fn get_partial_sig_ex(&self, x: &Scalar, my_nonce: &Scalar, total_nonce_bytes: &[u8;32], msg: &[u8], quorum: &HashSet<String>) -> Option<Scalar>
        {
            let my_sk = match self.get_coeff(x, quorum) {
                Some(k) => self.my_share.unwrap() * k,
                None => {
                    return None;
                }
            };
            

            let sh = self.shared.as_ref().unwrap();
            let total_pubkey = sh.evaluate_at(x);

            Some(sign_partial_ex(&my_sk, my_nonce, &total_pubkey, total_nonce_bytes, msg))
        }
    
        pub fn get_partial_sig(&self, my_nonce: &Scalar, total_nonce_bytes: &[u8;32], msg: &[u8], quorum: &HashSet<String>) -> Option<Scalar>
        {
            self.get_partial_sig_ex(&Scalar::from(0_u8), my_nonce, total_nonce_bytes, msg, quorum)
        }

    }

    pub fn test() {

        {
            let mut rng = OsRng;

            let mut seed = [0u8;32];
            OsRng.fill_bytes(&mut seed);
            let mut alice = State {
                my_seed: seed,
                my_moniker: "alice".to_string(),
                shared: None,
                my_share: None,
            };

            OsRng.fill_bytes(&mut seed);
            let mut bob = State {
                my_seed: seed,
                my_moniker: "bob".to_string(),
                shared: None,
                my_share: None,
            };

            OsRng.fill_bytes(&mut seed);
            let mut charlie = State {
                my_seed: seed,
                my_moniker: "charlie".to_string(),
                shared: None,
                my_share: None,
            };

            let mut all_datas = HashMap::new();
            all_datas.insert(alice.my_moniker.clone(), alice.generate_keys(2));
            all_datas.insert(bob.my_moniker.clone(), bob.generate_keys(2));
            all_datas.insert(charlie.my_moniker.clone(), charlie.generate_keys(2));

            let mut all_partial_shares = HashMap::new();
            all_partial_shares.insert(alice.my_moniker.clone(), alice.init_common(2, &all_datas).unwrap());

            all_partial_shares.insert(bob.my_moniker.clone(), bob.init_common(2, &all_datas).unwrap());
            all_partial_shares.insert(charlie.my_moniker.clone(), charlie.init_common(2, &all_datas).unwrap());

            alice.import_shares(&all_datas, &all_partial_shares).unwrap();
            bob.import_shares(&all_datas, &all_partial_shares).unwrap();
            charlie.import_shares(&all_datas, &all_partial_shares).unwrap();

            let msg = b"hello, world!";

            let shared_pubkey = ed25519_dalek::PublicKey::from_bytes(&alice.shared.as_ref().unwrap().pub_coeffs[0].compress().to_bytes()).unwrap();

            // 1. A+B
            {
                let mut quorum = HashSet::new();
                quorum.insert(alice.my_moniker.clone());
                quorum.insert(bob.my_moniker.clone());

                let n1 = Scalar::random(&mut rng);
                let n2 = Scalar::random(&mut rng);

                let total_nonce =
                    n1 * &ED25519_BASEPOINT_POINT +
                    n2 * &ED25519_BASEPOINT_POINT;

                let nonce_bytes = total_nonce.compress().to_bytes();
                  
                let sig_k =
                    alice.get_partial_sig(&n1, &nonce_bytes, msg, &quorum).unwrap() +
                    bob.get_partial_sig(&n2, &nonce_bytes, msg, &quorum).unwrap();

                let mut sig_bytes = [0u8; 64];
                sig_bytes[..32].copy_from_slice(&nonce_bytes);
                sig_bytes[32..].copy_from_slice(&sig_k.to_bytes());


                // verify signature
                let sig_obj = ed25519::Signature::from_bytes(&sig_bytes).unwrap();
                println!("A+B verify result: {:?}", shared_pubkey.verify_strict(msg, &sig_obj));

            }


            // 2. B+C
            {
                let mut quorum = HashSet::new();
                quorum.insert(bob.my_moniker.clone());
                quorum.insert(charlie.my_moniker.clone());

                let n1 = Scalar::random(&mut rng);
                let n2 = Scalar::random(&mut rng);

                let total_nonce =
                    n1 * &ED25519_BASEPOINT_POINT +
                    n2 * &ED25519_BASEPOINT_POINT;

                let nonce_bytes = total_nonce.compress().to_bytes();
                  
                let sig_k =
                    bob.get_partial_sig(&n1, &nonce_bytes, msg, &quorum).unwrap() +
                    charlie.get_partial_sig(&n2, &nonce_bytes, msg, &quorum).unwrap();

                let mut sig_bytes = [0u8; 64];
                sig_bytes[..32].copy_from_slice(&nonce_bytes);
                sig_bytes[32..].copy_from_slice(&sig_k.to_bytes());


                // verify signature
                let sig_obj = ed25519::Signature::from_bytes(&sig_bytes).unwrap();
                println!("B+C verify result: {:?}", shared_pubkey.verify_strict(msg, &sig_obj));

            }

        }

        let mut rng = OsRng;


        // Generate a keypair
        let kp = ed25519_dalek::Keypair::generate(&mut rng);

        let msg = b"hello world";

        // Sign (returns ed25519_dalek::Signature)
        let sig_dalek = kp.sign(msg);

        // Convert to ed25519::Signature (64-byte R||S)
        let sig = ed25519::Signature::from_bytes(&sig_dalek.to_bytes()).unwrap();

        // Verify using PublicKey::verify_strict
        let pk: ed25519_dalek::PublicKey = kp.public;
        pk.verify_strict(msg, &sig).unwrap();

        let (a_sk, a_actor) = ActorPub::create_rnd("Alice");
        let (b_sk, b_actor) = ActorPub::create_rnd("Bob");
        let (c_sk, c_actor) = ActorPub::create_rnd("Charlie");


        let mut q1 = Quorum {
            actors: Vec::new()
        };

        q1.actors.push(a_actor);
        q1.actors.push(b_actor);
        q1.actors.push(c_actor);

        let x = Scalar::from(5_u8); // agreed by convention

        let shared_pk = q1.evaluate_pub(&x);
        let shared_pubkey = ed25519_dalek::PublicKey::from_bytes(&shared_pk.compress().to_bytes()).unwrap();

        let msg = b"hello, world!";

        {
            // round 1, summation of nonces
            let a_nonce = Scalar::random(&mut rng);
            let b_nonce = Scalar::random(&mut rng);
            let c_nonce = Scalar::random(&mut rng);

            let total_nonce = 
                a_nonce * &ED25519_BASEPOINT_POINT +
                b_nonce * &ED25519_BASEPOINT_POINT +
                c_nonce * &ED25519_BASEPOINT_POINT;

            // round 2, summation of partial sigs
            let a_partial_key = q1.get_partial_key_by_idx(&x, &a_sk, 0);
            let b_partial_key = q1.get_partial_key_by_idx(&x, &b_sk, 1);
            let c_partial_key = q1.get_partial_key_by_idx(&x, &c_sk, 2);

            let asig = sign_partial(&a_partial_key, &a_nonce, &shared_pk, &total_nonce, msg);
            let bsig = sign_partial(&b_partial_key, &b_nonce, &shared_pk, &total_nonce, msg);
            let csig = sign_partial(&c_partial_key, &c_nonce, &shared_pk, &total_nonce, msg);

            let s = asig.1 + bsig.1 + csig.1;


            let mut sig_bytes = [0u8; 64];
            sig_bytes[..32].copy_from_slice(&asig.0);
            sig_bytes[32..].copy_from_slice(&s.to_bytes());

            let sig2 = ed25519::Signature::from_bytes(&sig_bytes).unwrap();

            let r2 = shared_pubkey.verify_strict(msg, &sig2);
            println!("another pubkey verify result: {:?}", r2);
        }

    }



}



fn main() {
    sss::test();
    
    let cli = Cli::parse();

    match cli.command {
        Commands::Rand(rand_args) => {
            let mut data = vec![0u8; rand_args.bytes];
            getrandom::getrandom(&mut data).unwrap();
            println!("{}", hex::encode(data));
        }
        Commands::GenerateKey(args) => {
            let sk = generate_sk(&args.seed);
            let pk = sk_to_pk(&sk);
            println!("{}", hex::encode(pk.to_bytes()));
        }
        Commands::Encrypt(args) => {
            let mut key = dh_get_key(&args);
            let data = read_blob(&args.data);

            let res = key.encrypt([&[]], &data).unwrap();
            println!("{}", hex::encode(res));
        }
        Commands::Decrypt(args) => {
            let mut key = dh_get_key(&args);
            let data = read_blob(&args.data);

            let res = key.decrypt([&[]], &data).unwrap();
            println!("{}", hex::encode(res));
        }

        Commands::EncryptDstackEnv(args) => {
            let peer_pk = read_pk(&args.pubkey);

            let mut rng = rand::thread_rng();
            let mut ephemeral_bytes = [0u8; 32];
            rng.fill_bytes(&mut ephemeral_bytes);

            let ephemeral_sk = x25519_dalek::StaticSecret::from(ephemeral_bytes);
            let ephemeral_pk = x25519_dalek::PublicKey::from(&ephemeral_sk);

            let shared_secret = ephemeral_sk.diffie_hellman(&peer_pk);

            let key = aes_gcm::Key::<Aes256Gcm>::from_slice(shared_secret.as_bytes());
            let cipher = Aes256Gcm::new(key);

            let mut iv_bytes = [0u8; 12];
            rng.fill_bytes(&mut iv_bytes);
            let nonce = Nonce::from_slice(&iv_bytes);

            let plaintext = args.data.as_bytes();
            let ciphertext = cipher
                .encrypt(nonce, plaintext)
                .expect("encryption failure");

            let mut final_blob = Vec::new();
            final_blob.extend_from_slice(ephemeral_pk.as_bytes());
            final_blob.extend_from_slice(&iv_bytes);
            final_blob.extend_from_slice(&ciphertext);

            println!("{}", BASE64.encode(final_blob));
        }

        Commands::DecryptDstackEnv(args) => {
            let sk_bytes = hex::decode(&args.privkey).expect("bad private key hex");
            let sk_arr: [u8; 32] = sk_bytes.try_into().expect("private key must be 32 bytes");
            let my_sk = x25519_dalek::StaticSecret::from(sk_arr);

            let blob = BASE64.decode(&args.data).expect("invalid base64 data");

            if blob.len() < 32 + 12 {
                panic!("Encrypted data too short");
            }

            let sender_pk_bytes: [u8; 32] = blob[0..32].try_into().unwrap();
            let iv_bytes: [u8; 12] = blob[32..44].try_into().unwrap();
            let ciphertext = &blob[44..];

            let sender_pk = x25519_dalek::PublicKey::from(sender_pk_bytes);

            let shared_secret = my_sk.diffie_hellman(&sender_pk);

            let key = aes_gcm::Key::<Aes256Gcm>::from_slice(shared_secret.as_bytes());
            let cipher = Aes256Gcm::new(key);
            let nonce = Nonce::from_slice(&iv_bytes);

            let plaintext = cipher
                .decrypt(nonce, ciphertext)
                .expect("decryption failed");

            println!(
                "{}",
                String::from_utf8(plaintext).expect("decrypted data is not valid utf8")
            );
        }
    }
}
