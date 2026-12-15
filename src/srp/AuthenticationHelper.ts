/*!
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

import { bytesToBase64, bytesToHex, concatBytes, hexToBytes, utf8Encode } from '../bytes';
import { Sha256 } from '@aws-crypto/sha256-js';

import BigInteger from './BigInteger';
import WordArray from './WordArray';
import { CognitoAuthError } from '../types';

function randomBytes(nBytes: number): Uint8Array {
	return hexToBytes(new WordArray().random(nBytes).toString());
}

const HEX_MSB_REGEX = /^[89a-f]/i;

const initN =
	'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1' +
	'29024E088A67CC74020BBEA63B139B22514A08798E3404DD' +
	'EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245' +
	'E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED' +
	'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D' +
	'C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F' +
	'83655D23DCA3AD961C62F356208552BB9ED529077096966D' +
	'670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B' +
	'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9' +
	'DE2BCBF6955817183995497CEA956AE515D2261898FA0510' +
	'15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64' +
	'ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7' +
	'ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B' +
	'F12FFA06D98A0864D87602733EC86A64521F2B18177B200C' +
	'BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31' +
	'43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF';

const newPasswordRequiredChallengeUserAttributePrefix = 'userAttributes.';

export default class AuthenticationHelper {
	private N: BigInteger;
	private g: BigInteger;
	private k: BigInteger;
	private smallAValue: BigInteger;
	private largeAValuePromise: Promise<BigInteger> | undefined;
	private infoBits: Uint8Array;
	private poolName: string;
	private UValue!: BigInteger;
	private UHexHash!: string;
	private randomPassword!: string;
	private SaltToHashDevices!: string;
	private verifierDevices!: string;

	constructor(PoolName: string) {
		this.N = new BigInteger(initN, 16);
		this.g = new BigInteger('2', 16);
		this.k = new BigInteger(
			this.hexHash(`${this.padHex(this.N)}${this.padHex(this.g)}`),
			16
		);

		this.smallAValue = this.generateRandomSmallA();
		// Fire-and-forget: pre-compute largeAValue
		this.getLargeAValue().catch(() => { /* precompute failure resurfaces on the awaited call */ });

		this.infoBits = utf8Encode('Caldera Derived Key');

		this.poolName = PoolName;
	}

	getSmallAValue(): BigInteger {
		return this.smallAValue;
	}

	getLargeAValue(): Promise<BigInteger> {
		// Cache the promise, not the resolved value: callers that arrive while the
		// constructor's precompute is still in flight share it instead of computing A again.
		if (!this.largeAValuePromise) {
			const promise = this.calculateA(this.smallAValue);
			this.largeAValuePromise = promise;
			// Drop a failed attempt so the next call computes A again.
			promise.catch(() => {
				if (this.largeAValuePromise === promise) {
					this.largeAValuePromise = undefined;
				}
			});
		}
		return this.largeAValuePromise;
	}

	private generateRandomSmallA(): BigInteger {
		// This will be interpreted as a postive 128-bit integer
		const hexRandom = bytesToHex(randomBytes(128));

		const randomBigInt = new BigInteger(hexRandom, 16);

		// There is no need to do randomBigInt.mod(this.N - 1) as N (3072-bit) is > 128 bytes (1024-bit)

		return randomBigInt;
	}

	private generateRandomString(): string {
		return bytesToBase64(randomBytes(40));
	}

	getRandomPassword(): string {
		return this.randomPassword;
	}

	getSaltDevices(): string {
		return this.SaltToHashDevices;
	}

	getVerifierDevices(): string {
		return this.verifierDevices;
	}

	async generateHashDevice(
		deviceGroupKey: string,
		username: string
	): Promise<void> {
		this.randomPassword = this.generateRandomString();
		const combinedString = `${deviceGroupKey}${username}:${this.randomPassword}`;
		const hashedString = this.hash(combinedString);

		const hexRandom = bytesToHex(randomBytes(16));

		// The random hex will be unambiguously represented as a postive integer
		this.SaltToHashDevices = this.padHex(new BigInteger(hexRandom, 16));

		const verifierDevicesNotPadded = await this.g.modPow(
			new BigInteger(
				this.hexHash(this.SaltToHashDevices + hashedString),
				16
			),
			this.N
		);

		this.verifierDevices = this.padHex(verifierDevicesNotPadded);
	}

	private async calculateA(a: BigInteger): Promise<BigInteger> {
		const A = await this.g.modPow(a, this.N);

		if (A.mod(this.N).equals(BigInteger.ZERO)) {
			throw new CognitoAuthError('Illegal parameter. A mod N cannot be 0.', 'SignInException');
		}

		return A;
	}

	private calculateU(A: BigInteger, B: BigInteger): BigInteger {
		this.UHexHash = this.hexHash(this.padHex(A) + this.padHex(B));
		const finalU = new BigInteger(this.UHexHash, 16);

		return finalU;
	}

	private hash(buf: string | Uint8Array): string {
		const awsCryptoHash = new Sha256();
		awsCryptoHash.update(buf);

		const resultFromAWSCrypto = awsCryptoHash.digestSync();
		const hashHex = bytesToHex(resultFromAWSCrypto);

		return new Array(64 - hashHex.length).join('0') + hashHex;
	}

	private hexHash(hexStr: string): string {
		return this.hash(hexToBytes(hexStr));
	}

	private computehkdf(ikm: Uint8Array, salt: Uint8Array): Uint8Array {
		const infoBitsBuffer = concatBytes(this.infoBits, utf8Encode(String.fromCharCode(1)));

		const awsCryptoHash = new Sha256(salt);
		awsCryptoHash.update(ikm);

		const resultFromAWSCryptoPrk = awsCryptoHash.digestSync();
		const awsCryptoHashHmac = new Sha256(resultFromAWSCryptoPrk);
		awsCryptoHashHmac.update(infoBitsBuffer);

		const resultFromAWSCryptoHmac = awsCryptoHashHmac.digestSync();
		const hashHexFromAWSCrypto = resultFromAWSCryptoHmac;
		const currentHex = hashHexFromAWSCrypto.slice(0, 16);

		return currentHex;
	}

	async getPasswordAuthenticationKey(
		username: string,
		password: string,
		serverBValue: BigInteger,
		salt: BigInteger
	): Promise<Uint8Array> {
		if (serverBValue.mod(this.N).equals(BigInteger.ZERO)) {
			throw new CognitoAuthError('B cannot be zero.', 'SignInException');
		}

		const largeAValue = await this.getLargeAValue();
		this.UValue = this.calculateU(largeAValue, serverBValue);

		if (this.UValue.equals(BigInteger.ZERO)) {
			throw new CognitoAuthError('U cannot be zero.', 'SignInException');
		}

		const usernamePassword = `${this.poolName}${username}:${password}`;
		const usernamePasswordHash = this.hash(usernamePassword);

		const xValue = new BigInteger(
			this.hexHash(this.padHex(salt) + usernamePasswordHash),
			16
		);

		const sValue = await this.calculateS(xValue, serverBValue);

		const hkdf = this.computehkdf(
			hexToBytes(this.padHex(sValue)),
			hexToBytes(this.padHex(this.UValue))
		);

		return hkdf;
	}

	private async calculateS(
		xValue: BigInteger,
		serverBValue: BigInteger
	): Promise<BigInteger> {
		const gModPowXN = await this.g.modPow(xValue, this.N);

		const intValue2 = serverBValue.subtract(this.k.multiply(gModPowXN));
		const result = await intValue2.modPow(
			this.smallAValue.add(this.UValue.multiply(xValue)),
			this.N
		);

		return result.mod(this.N);
	}

	getNewPasswordRequiredChallengeUserAttributePrefix(): string {
		return newPasswordRequiredChallengeUserAttributePrefix;
	}

	padHex(bigInt: BigInteger): string {
		if (!(bigInt instanceof BigInteger)) {
			throw new CognitoAuthError('Not a BigInteger', 'SignInException');
		}

		const isNegative = bigInt.compareTo(BigInteger.ZERO) < 0;

		/* Get a hex string for abs(bigInt) */
		let hexStr = bigInt.abs().toString(16);

		/* Pad hex to even length if needed */
		hexStr = hexStr.length % 2 !== 0 ? `0${hexStr}` : hexStr;

		/* Prepend "00" if the most significant bit is set */
		hexStr = HEX_MSB_REGEX.test(hexStr) ? `00${hexStr}` : hexStr;

		if (isNegative) {
			/* Flip the bits of the representation */
			const invertedNibbles = hexStr
				.split('')
				.map((x) => {
					const invertedNibble = ~parseInt(x, 16) & 0xf;
					return '0123456789ABCDEF'.charAt(invertedNibble);
				})
				.join('');

			/* After flipping the bits, add one to get the 2's complement representation */
			const flippedBitsBI = new BigInteger(invertedNibbles, 16).add(
				BigInteger.ONE
			);

			hexStr = flippedBitsBI.toString(16);

			/*
			For hex strings starting with 'FF8', 'FF' can be dropped, e.g. 0xFFFF80=0xFF80=0x80=-128

			Any sequence of '1' bits on the left can always be substituted with a single '1' bit
			without changing the represented value.

			This only happens in the case when the input is 80...00
			*/
			if (hexStr.toUpperCase().startsWith('FF8')) {
				hexStr = hexStr.substring(2);
			}
		}

		return hexStr;
	}
}
