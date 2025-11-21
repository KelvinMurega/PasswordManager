"use strict";

/********* External Imports ********/

const {
  subtle,
  stringToBuffer,
  bufferToString,
  encodeBuffer,
  decodeBuffer,
  getRandomBytes,
  HMACtoAESKey,    // Using the function from lib.js
  HMACtoHMACKey   // Using the function from lib.js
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
  const passwordKey = await subtle.importKey(
    'raw',
    stringToBuffer(password),
    'PBKDF2',
    false,
    ['deriveKey'] //
  );

  const masterKey = await subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt,
      iterations: PBKDF2_ITERATIONS, //
      hash: 'SHA-256' //
    },
    passwordKey,
    {
      name: 'HMAC',
      hash: 'SHA-256',
      length: 256
    },
    true, // We set this to 'true' so we can export/use it
    ['sign'] // This key will be used as a PRF to derive sub-keys
  );

  return masterKey;
}

/**
 * Computes SHA-256 hash of a string
 * @param {string} data - The string to hash
 * @returns {Promise<string>} Base64 encoded hash
 */
async function computeSHA256(data) {
  const dataBuffer = stringToBuffer(data);
  const hashBuffer = await subtle.digest('SHA-256', dataBuffer);
  return encodeBuffer(hashBuffer);
}

/**
 * Computes HMAC of a string using the provided key
 * @param {CryptoKey} key - The HMAC key
 * @param {string} data - The string to sign
 * @returns {Promise<string>} Base64 encoded HMAC
 */
async function computeHMAC(key, data) {
  const dataBuffer = stringToBuffer(data);
  const hmacBuffer = await subtle.sign('HMAC', key, dataBuffer);
  return encodeBuffer(hmacBuffer);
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
    const aesKey = await HMACtoAESKey(masterKey, "aes-key-for-gcm");
    const hmacKey = await HMACtoHMACKey(masterKey, "hmac-key-for-domains");
    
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
    const aesKey = await HMACtoAESKey(masterKey, "aes-key-for-gcm");
    const hmacKey = await HMACtoHMACKey(masterKey, "hmac-key-for-domains");
    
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
    // This MUST be the same as the AAD used during encryption.
    const aad = stringToBuffer(name); //

    try {
      // 5. Decrypt the value using AES-GCM
      const decryptedBuffer = await subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: iv,
          additionalData: aad // <-- Verifies AAD, preventing swap attacks
        },
        this.secrets.aesKey,
        ciphertext
      );
      
      // 6. Convert decrypted buffer back to string and un-pad
      const paddedPassword = bufferToString(decryptedBuffer);
      const password = paddedPassword.replace(/\0/g, ''); // <-- Removes all null padding
      
      return password;

    } catch (error) {
      // 7. If decryption fails, the data was tampered with (e.g., swap attack)
      throw new Error("Decryption failed: data may have been tampered with!"); //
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
    // 1. Hash the domain name using HMAC to create the key for KVS
    const hashedDomain = await computeHMAC(this.secrets.hmacKey, name); //
    
    // 2. Pad the password to a fixed length to hide length information
    const paddedValue = value.padEnd(MAX_PASSWORD_LENGTH, '\0'); //
    const valueBuffer = stringToBuffer(paddedValue);
    
    // 3. Generate a random IV (12 bytes for AES-GCM)
    const iv = getRandomBytes(12);
    
    // 4. Create AAD from the plaintext domain name for swap attack defense
    const aad = stringToBuffer(name);
    
    // 5. Encrypt the *padded* value using AES-GCM
    const ciphertext = await subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: iv,
        additionalData: aad // <-- This binds the ciphertext to the domain name
      },
      this.secrets.aesKey,
      valueBuffer
    );
    
    // 6. Store IV and ciphertext as Base64 strings in a JSON object
    const encryptedData = JSON.stringify({
      iv: encodeBuffer(iv),
      ciphertext: encodeBuffer(ciphertext)
    });
    
    // 7. Store in KVS using hashed domain as key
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