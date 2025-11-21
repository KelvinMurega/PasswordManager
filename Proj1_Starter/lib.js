"use strict";

const crypto = require('crypto');

/**
 * Converts a plaintext string into a buffer for use in SubtleCrypto functions.
 * @param {string} str - A plaintext string
 * @returns {Buffer} A buffer representation for use in SubtleCrypto functions
 */
function stringToBuffer(str) {
    return Buffer.from(str);
}

/**
 * Converts a buffer object representing string data back into a string
 * @param {BufferSource} buf - A buffer containing string data
 * @returns {string} The original string
 */
function bufferToString(buf) {
    return Buffer.from(buf).toString();
}

/**
 * Converts a buffer to a Base64 string which can be used as a key in a map and
 * can be easily serialized.
 * @param {BufferSource} buf - A buffer-like object
 * @returns {string} A Base64 string representing the bytes in the buffer
 */
function encodeBuffer(buf) {
    return Buffer.from(buf).toString('base64');
}

/**
 * Converts a Base64 string back into a buffer
 * @param {string} base64 - A Base64 string representing a buffer
 * @returns {Buffer} A Buffer object
 */
function decodeBuffer(base64) {
    return Buffer.from(base64, "base64")
}

/**
 * Generates a buffer of random bytes
 * @param {number} len - The number of random bytes
 * @returns {Uint8Array} A buffer of `len` random bytes
 */
function getRandomBytes(len) {
    return crypto.randomBytes(len);
}

// Derive a key using HMAC-SHA256 from a master key and a label, for AES or HMAC
function HMACtoAESKey(masterKey, label) {
    // masterKey: Buffer
    // label: string
    // Returns: Buffer (32 bytes for AES-256)
    return crypto.createHmac('sha256', masterKey).update(label).digest();
}

function HMACtoHMACKey(masterKey, label) {
    // Same as above, but for HMAC key
    return crypto.createHmac('sha256', masterKey).update(label).digest();
}

module.exports = {
    stringToBuffer,
    bufferToString,
    encodeBuffer,
    decodeBuffer,
    getRandomBytes,
    HMACtoAESKey,
    HMACtoHMACKey
}