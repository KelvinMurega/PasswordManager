"use strict";

/********* External Imports ********/

const crypto = require('crypto');
const {
  stringToBuffer,
  bufferToString,
  encodeBuffer,
  decodeBuffer,
  getRandomBytes,
  HMACtoAESKey,
  HMACtoHMACKey
} = require('./lib');

/********* Constants ********/

const PBKDF2_ITERATIONS = 100000; // number of iterations for PBKDF2 algorithm
const MAX_PASSWORD_LENGTH = 64;   // we can assume no password is longer than this many characters
const SALT_LENGTH = 16;           // 16 bytes (128 bits) for salt
const PASSWORD_VERIFIER_CONSTANT = "password-verifier"; // constant string for password verification

/********* Helper Functions ********/

/**
 * Derives a master key from password and salt using PBKDF2
 * @param {string} password - The user's password
 * @param {Uint8Array} salt - The salt bytes
 * @returns {Promise<CryptoKey>} The master key
 */
async function deriveMasterKey(password, salt) {
  // Returns a Buffer (32 bytes for SHA-256)
  return crypto.pbkdf2Sync(password, salt, PBKDF2_ITERATIONS, 32, 'sha256');
}

/**
 * Computes SHA-256 hash of a string
 * @param {string} data - The string to hash
 * @returns {Promise<string>} Base64 encoded hash
 */
async function computeSHA256(data) {
  const hash = crypto.createHash('sha256').update(data).digest();
  return encodeBuffer(hash);
}

/**
 * Computes HMAC of a string using the provided key
 * @param {CryptoKey} key - The HMAC key
 * @param {string} data - The string to sign
 * @returns {Promise<string>} Base64 encoded HMAC
 */
async function computeHMAC(key, data) {
  // key: Buffer, data: string
  const hmac = crypto.createHmac('sha256', key).update(data).digest();
  return encodeBuffer(hmac);
}

/********* Implementation ********/
class Keychain {
  /**
   * Initializes the keychain using the provided information.
   * Arguments:
   * aesKey: CryptoKey for AES-GCM encryption/decryption
   * hmacKey: CryptoKey for HMAC-SHA-256 hashing
   * salt: Uint8Array (buffer) of the salt used
   * kvs: object (key-value store)
   * Return Type: void
   */
  constructor(aesKey, hmacKey, salt, kvs) {
    this.secrets = {
      /* Store member variables that you intend to be private here
         (information that an adversary should NOT see). */
      aesKey: aesKey,   // Encryption key must be secret
      hmacKey: hmacKey  // HMAC key must be secret
    };
    this.data = {
      /* Store member variables that you intend to be public here
         (i.e. information that will not compromise security if an adversary sees) */
      salt: salt,   // Salt can be public, store the buffer
      kvs: kvs      // KVS is encrypted, so the structure can be public
    };
  };

  /** * Creates an empty keychain with the given password.
   *
   * Arguments:
   * password: string
   * Return Type: Keychain
   */
  static async init(password) {
    // Generate a new 16-byte (128-bit) random salt
    const salt = getRandomBytes(SALT_LENGTH); //
    
    // Derive master key from password and salt using PBKDF2
    const masterKey = await deriveMasterKey(password, salt); //
    
    // Derive sub-keys from master key using HMAC-as-a-PRF
    const aesKey = HMACtoAESKey(masterKey, "aes-key-for-gcm");
    const hmacKey = HMACtoHMACKey(masterKey, "hmac-key-for-domains");
    
    // Create a new Keychain with empty KVS
    const kvs = {};
    
    // Instantiate and return new Keychain object
    // We store the raw salt buffer internally
    return new Keychain(aesKey, hmacKey, salt, kvs);
  }

  /**
   * Loads the keychain state from the provided representation (repr).
   *
   * Arguments:
   * password:         string
   * repr:             string
   * trustedDataCheck: string
   * Return Type: Keychain
   */
  static async load(password, repr, trustedDataCheck) {
    // 1. Rollback check: if trustedDataCheck is provided, verify integrity first
    if (trustedDataCheck !== undefined && trustedDataCheck !== null) {
      const computedChecksum = await computeSHA256(repr);
      if (computedChecksum !== trustedDataCheck) {
        throw new Error("Integrity check failed: data has been tampered with"); //
      }
    }
    
    // 2. Parse and extract data from JSON string
    const parsedData = JSON.parse(repr);
    const saltBase64 = parsedData.salt;
    const kvs = parsedData.kvs; // This is the 'kvs' field
    const storedPasswordVerifier = parsedData.passwordVerifier;
    
    // 3. Decode salt from Base64
    const salt = decodeBuffer(saltBase64); //
    
    // 4. Re-derive keys using the same process as init
    const masterKey = await deriveMasterKey(password, salt);
    const aesKey = HMACtoAESKey(masterKey, "aes-key-for-gcm");
    const hmacKey = HMACtoHMACKey(masterKey, "hmac-key-for-domains");
    
    // 5. Verify password by re-computing password verifier and comparing
    const computedPasswordVerifier = await computeHMAC(hmacKey, PASSWORD_VERIFIER_CONSTANT);
    if (computedPasswordVerifier !== storedPasswordVerifier) {
      throw new Error("Incorrect password"); //
    }
    
    // 6. If all checks pass, instantiate and return new Keychain object
    return new Keychain(aesKey, hmacKey, salt, kvs);
  };

  /**
   * Returns a JSON serialization of the contents of the keychain.
   *
   * Return Type: array [json_string, hash_string]
   */ 
  async dump() {
    // 1. Create password verifier using HMAC of constant string
    const passwordVerifier = await computeHMAC(this.secrets.hmacKey, PASSWORD_VERIFIER_CONSTANT);
    
    // 2. Create storable object with salt (as Base64), kvs, and password verifier
    const storableObject = {
      salt: encodeBuffer(this.data.salt), // Encode salt buffer to Base64 for storage
      kvs: this.data.kvs, //
      passwordVerifier: passwordVerifier
    };
    
    // 3. Serialize to JSON string
    const jsonString = JSON.stringify(storableObject);
    
    // 4. Compute SHA-256 checksum of JSON string
    const checksum = await computeSHA256(jsonString);
    
    // 5. Return [json_string, hash_string]
    return [jsonString, checksum];
  };

  /**
   * Fetches the data (as a string) corresponding to the given domain from the KVS.
   *
   * Arguments:
   * name: string
   * Return Type: Promise<string>
   */
  async get(name) {
    // 1. Hash the domain name using HMAC to get the key for KVS lookup
    const hashedDomain = await computeHMAC(this.secrets.hmacKey, name); //
    
    // 2. Check if the hashed domain exists in KVS
    const entry = this.data.kvs[hashedDomain];
    if (!entry) {
      return null; //
    }
    
    // 3. Decode the stored data
    const encryptedObj = JSON.parse(entry);
    const iv = decodeBuffer(encryptedObj.iv);
    const ciphertext = decodeBuffer(encryptedObj.ciphertext);
    
    // 4. Create the AAD using the plaintext domain name.
    const aad = stringToBuffer(name);
    try {
      // Node.js AES-GCM expects tag to be last 16 bytes of ciphertext
      const tag = ciphertext.slice(ciphertext.length - 16);
      const encText = ciphertext.slice(0, ciphertext.length - 16);
      const decipher = crypto.createDecipheriv('aes-256-gcm', this.secrets.aesKey, iv);
      decipher.setAAD(aad);
      decipher.setAuthTag(tag);
      let decrypted = decipher.update(encText);
      decrypted = Buffer.concat([decrypted, decipher.final()]);
      const paddedPassword = bufferToString(decrypted);
      const password = paddedPassword.replace(/\0/g, '');
      return password;
    } catch (error) {
      throw new Error("Decryption failed: data may have been tampered with!");
    }
  };

  /** * Inserts the domain and associated data into the KVS.
  *
  * Arguments:
  * name: string
  * value: string
  * Return Type: void
  */
  async set(name, value) {
    const hashedDomain = await computeHMAC(this.secrets.hmacKey, name);
    const paddedValue = value.padEnd(MAX_PASSWORD_LENGTH, '\0');
    const valueBuffer = stringToBuffer(paddedValue);
    const iv = getRandomBytes(12);
    const aad = stringToBuffer(name);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.secrets.aesKey, iv);
    cipher.setAAD(aad);
    let encrypted = cipher.update(valueBuffer);
    encrypted = Buffer.concat([encrypted, cipher.final()]);
    const tag = cipher.getAuthTag();
    const ciphertext = Buffer.concat([encrypted, tag]);
    const encryptedData = JSON.stringify({
      iv: encodeBuffer(iv),
      ciphertext: encodeBuffer(ciphertext)
    });
    this.data.kvs[hashedDomain] = encryptedData;
  };

  /**
   * Removes the record with name from the password manager. Returns true
   * if the record with the specified name is removed, false otherwise.
   *
   * Arguments:
   * name: string
   * Return Type: Promise<boolean>
   */
  async remove(name) {
    // 1. Hash the domain name using HMAC to get the key for KVS lookup
    const hashedDomain = await computeHMAC(this.secrets.hmacKey, name);
    
    // 2. Check if the hashed domain exists in KVS
    if (hashedDomain in this.data.kvs) {
      // 3. Delete the entry
      delete this.data.kvs[hashedDomain];
      return true; //
    }
    
    // 4. Entry not found
    return false; //
  };
};

module.exports = { Keychain }