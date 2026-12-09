/*!
 * Copyright (c) 2003-2005  Tom Wu
 * All Rights Reserved.
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS-IS" AND WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS, IMPLIED OR OTHERWISE, INCLUDING WITHOUT LIMITATION, ANY
 * WARRANTY OF MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.
 *
 * IN NO EVENT SHALL TOM WU BE LIABLE FOR ANY SPECIAL, INCIDENTAL,
 * INDIRECT OR CONSEQUENTIAL DAMAGES OF ANY KIND, OR ANY DAMAGES WHATSOEVER
 * RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER OR NOT ADVISED OF
 * THE POSSIBILITY OF DAMAGE, AND ON ANY THEORY OF LIABILITY, ARISING OUT
 * OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 * In addition, the following condition applies:
 *
 * All redistributions must retain an intact copy of this copyright notice
 * and disclaimer.
 */

import { CognitoAuthError } from '../types';

// Bits per digit
const dbits = 28;
const DB = dbits;
const DM = (1 << DB) - 1;
const DV = 1 << DB;
const BI_FP = 52;
const FV = Math.pow(2, BI_FP);
const F1 = BI_FP - DB;
const F2 = 2 * DB - BI_FP;

// Digit conversions
const BI_RM = '0123456789abcdefghijklmnopqrstuvwxyz';
const BI_RC: number[] = [];
let rr: number;
let vv: number;
rr = '0'.charCodeAt(0);
for (vv = 0; vv <= 9; ++vv) BI_RC[rr++] = vv;
rr = 'a'.charCodeAt(0);
for (vv = 10; vv < 36; ++vv) BI_RC[rr++] = vv;
rr = 'A'.charCodeAt(0);
for (vv = 10; vv < 36; ++vv) BI_RC[rr++] = vv;

function int2char(n: number): string {
	return BI_RM.charAt(n);
}

function intAt(s: string, i: number): number {
	const c = BI_RC[s.charCodeAt(i)];
	return c == null ? -1 : c;
}

function nbits(x: number): number {
	let r = 1;
	let t: number;
	if ((t = x >>> 16) != 0) {
		x = t;
		r += 16;
	}
	if ((t = x >> 8) != 0) {
		x = t;
		r += 8;
	}
	if ((t = x >> 4) != 0) {
		x = t;
		r += 4;
	}
	if ((t = x >> 2) != 0) {
		x = t;
		r += 2;
	}
	if ((t = x >> 1) != 0) {
		x = t;
		r += 1;
	}
	return r;
}

class Montgomery {
	private m: BigInteger;
	private mp: number;
	private mpl: number;
	private mph: number;
	private um: number;
	private mt2: number;

	constructor(m: BigInteger) {
		this.m = m;
		this.mp = m.invDigit();
		this.mpl = this.mp & 0x7fff;
		this.mph = this.mp >> 15;
		this.um = (1 << (DB - 15)) - 1;
		this.mt2 = 2 * m.t;
	}

	convert(x: BigInteger): BigInteger {
		const r = new BigInteger(null);
		x.abs().dlShiftTo(this.m.t, r);
		r.divRemTo(this.m, null, r);
		if (x.s < 0 && r.compareTo(BigInteger.ZERO) > 0) this.m.subTo(r, r);
		return r;
	}

	revert(x: BigInteger): BigInteger {
		const r = new BigInteger(null);
		x.copyTo(r);
		this.reduce(r);
		return r;
	}

	reduce(x: BigInteger): void {
		while (x.t <= this.mt2) x.digits[x.t++] = 0;
		for (let i = 0; i < this.m.t; ++i) {
			let j = x.digits[i] & 0x7fff;
			const u0 =
				(j * this.mpl +
					(((j * this.mph + (x.digits[i] >> 15) * this.mpl) & this.um) <<
						15)) &
				DM;
			j = i + this.m.t;
			x.digits[j] += this.m.am(0, u0, x, i, 0, this.m.t);
			while (x.digits[j] >= DV) {
				x.digits[j] -= DV;
				x.digits[++j]++;
			}
		}
		x.clamp();
		x.drShiftTo(this.m.t, x);
		if (x.compareTo(this.m) >= 0) x.subTo(this.m, x);
	}

	sqrTo(x: BigInteger, r: BigInteger): void {
		x.squareTo(r);
		this.reduce(r);
	}

	mulTo(x: BigInteger, y: BigInteger, r: BigInteger): void {
		x.multiplyTo(y, r);
		this.reduce(r);
	}
}

export default class BigInteger {
	digits: number[] = [];
	t = 0;
	s = 0;

	static ZERO: BigInteger = new BigInteger('0', 16);
	static ONE: BigInteger = new BigInteger('1', 16);

	constructor(a: string | null, b?: number) {
		if (a != null) {
			if (b === 10) {
				this.fromBase10(a);
			} else if (typeof b === 'number') {
				this.fromString(a, b);
			}
		}
	}

	// compute w_j += (x*this_i), propagate carries
	am(i: number, x: number, w: BigInteger, j: number, c: number, n: number): number {
		const xl = x & 0x3fff;
		const xh = x >> 14;
		while (--n >= 0) {
			let l = this.digits[i] & 0x3fff;
			const h = this.digits[i++] >> 14;
			const m = xh * l + h * xl;
			l = xl * l + ((m & 0x3fff) << 14) + w.digits[j] + c;
			c = (l >> 28) + (m >> 14) + xh * h;
			w.digits[j++] = l & 0xfffffff;
		}
		return c;
	}

	copyTo(r: BigInteger): void {
		for (let i = this.t - 1; i >= 0; --i) r.digits[i] = this.digits[i];
		r.t = this.t;
		r.s = this.s;
	}

	fromInt(x: number): void {
		this.t = 1;
		this.s = x < 0 ? -1 : 0;
		if (x > 0) this.digits[0] = x;
		else if (x < -1) this.digits[0] = x + DV;
		else this.t = 0;
	}

	fromString(s: string, b: number): void {
		let k: number;
		if (b == 16) k = 4;
		else if (b == 8) k = 3;
		else if (b == 2) k = 1;
		else if (b == 32) k = 5;
		else if (b == 4) k = 2;
		else throw new CognitoAuthError('Only radix 2, 4, 8, 16, 32 are supported', 'SignInException');
		this.t = 0;
		this.s = 0;
		let i = s.length;
		let mi = false;
		let sh = 0;
		while (--i >= 0) {
			const x = intAt(s, i);
			if (x < 0) {
				if (s.charAt(i) == '-') mi = true;
				continue;
			}
			mi = false;
			if (sh == 0) this.digits[this.t++] = x;
			else if (sh + k > DB) {
				this.digits[this.t - 1] |= (x & ((1 << (DB - sh)) - 1)) << sh;
				this.digits[this.t++] = x >> (DB - sh);
			} else this.digits[this.t - 1] |= x << sh;
			sh += k;
			if (sh >= DB) sh -= DB;
		}
		this.clamp();
		if (mi) BigInteger.ZERO.subTo(this, this);
	}

	private fromBase10(s: string): void {
		// Convert decimal string to hex, then parse with fromString radix 16
		let negative = false;
		let str = s;
		if (str.charAt(0) === '-') {
			negative = true;
			str = str.substring(1);
		}
		if (str === '0' || str === '') {
			this.t = 0;
			this.s = 0;
			return;
		}
		// Use BigInt for decimal-to-hex conversion
		let val = globalThis.BigInt(str);
		if (negative) val = -val;
		const hex = val >= 0n ? val.toString(16) : '-' + (-val).toString(16);
		this.fromString(hex, 16);
	}

	clamp(): void {
		const c = this.s & DM;
		while (this.t > 0 && this.digits[this.t - 1] == c) --this.t;
	}

	toString(b?: number): string {
		const radix = b ?? 16;
		if (this.s < 0) return '-' + this.negate().toString(radix);
		let k: number;
		if (radix == 16) k = 4;
		else if (radix == 8) k = 3;
		else if (radix == 2) k = 1;
		else if (radix == 32) k = 5;
		else if (radix == 4) k = 2;
		else throw new CognitoAuthError('Only radix 2, 4, 8, 16, 32 are supported', 'SignInException');
		const km = (1 << k) - 1;
		let d: number;
		let m = false;
		let r = '';
		let i = this.t;
		let p = DB - ((i * DB) % k);
		if (i-- > 0) {
			if (p < DB && (d = this.digits[i] >> p) > 0) {
				m = true;
				r = int2char(d);
			}
			while (i >= 0) {
				if (p < k) {
					d = (this.digits[i] & ((1 << p) - 1)) << (k - p);
					d |= this.digits[--i] >> (p += DB - k);
				} else {
					d = (this.digits[i] >> (p -= k)) & km;
					if (p <= 0) {
						p += DB;
						--i;
					}
				}
				if (d > 0) m = true;
				if (m) r += int2char(d);
			}
		}
		return m ? r : '0';
	}

	negate(): BigInteger {
		const r = new BigInteger(null);
		BigInteger.ZERO.subTo(this, r);
		return r;
	}

	abs(): BigInteger {
		return this.s < 0 ? this.negate() : this;
	}

	compareTo(a: BigInteger): number {
		let r = this.s - a.s;
		if (r != 0) return r;
		let i = this.t;
		r = i - a.t;
		if (r != 0) return this.s < 0 ? -r : r;
		while (--i >= 0) if ((r = this.digits[i] - a.digits[i]) != 0) return r;
		return 0;
	}

	bitLength(): number {
		if (this.t <= 0) return 0;
		return DB * (this.t - 1) + nbits(this.digits[this.t - 1] ^ (this.s & DM));
	}

	dlShiftTo(n: number, r: BigInteger): void {
		let i: number;
		for (i = this.t - 1; i >= 0; --i) r.digits[i + n] = this.digits[i];
		for (i = n - 1; i >= 0; --i) r.digits[i] = 0;
		r.t = this.t + n;
		r.s = this.s;
	}

	drShiftTo(n: number, r: BigInteger): void {
		for (let i = n; i < this.t; ++i) r.digits[i - n] = this.digits[i];
		r.t = Math.max(this.t - n, 0);
		r.s = this.s;
	}

	lShiftTo(n: number, r: BigInteger): void {
		const bs = n % DB;
		const cbs = DB - bs;
		const bm = (1 << cbs) - 1;
		const ds = Math.floor(n / DB);
		let c = (this.s << bs) & DM;
		let i: number;
		for (i = this.t - 1; i >= 0; --i) {
			r.digits[i + ds + 1] = (this.digits[i] >> cbs) | c;
			c = (this.digits[i] & bm) << bs;
		}
		for (i = ds - 1; i >= 0; --i) r.digits[i] = 0;
		r.digits[ds] = c;
		r.t = this.t + ds + 1;
		r.s = this.s;
		r.clamp();
	}

	rShiftTo(n: number, r: BigInteger): void {
		r.s = this.s;
		const ds = Math.floor(n / DB);
		if (ds >= this.t) {
			r.t = 0;
			return;
		}
		const bs = n % DB;
		const cbs = DB - bs;
		const bm = (1 << bs) - 1;
		r.digits[0] = this.digits[ds] >> bs;
		for (let i = ds + 1; i < this.t; ++i) {
			r.digits[i - ds - 1] |= (this.digits[i] & bm) << cbs;
			r.digits[i - ds] = this.digits[i] >> bs;
		}
		if (bs > 0) r.digits[this.t - ds - 1] |= (this.s & bm) << cbs;
		r.t = this.t - ds;
		r.clamp();
	}

	subTo(a: BigInteger, r: BigInteger): void {
		let i = 0;
		let c = 0;
		const m = Math.min(a.t, this.t);
		while (i < m) {
			c += this.digits[i] - a.digits[i];
			r.digits[i++] = c & DM;
			c >>= DB;
		}
		if (a.t < this.t) {
			c -= a.s;
			while (i < this.t) {
				c += this.digits[i];
				r.digits[i++] = c & DM;
				c >>= DB;
			}
			c += this.s;
		} else {
			c += this.s;
			while (i < a.t) {
				c -= a.digits[i];
				r.digits[i++] = c & DM;
				c >>= DB;
			}
			c -= a.s;
		}
		r.s = c < 0 ? -1 : 0;
		if (c < -1) r.digits[i++] = DV + c;
		else if (c > 0) r.digits[i++] = c;
		r.t = i;
		r.clamp();
	}

	multiplyTo(a: BigInteger, r: BigInteger): void {
		const x = this.abs();
		const y = a.abs();
		let i = x.t;
		r.t = i + y.t;
		while (--i >= 0) r.digits[i] = 0;
		for (i = 0; i < y.t; ++i)
			r.digits[i + x.t] = x.am(0, y.digits[i], r, i, 0, x.t);
		r.s = 0;
		r.clamp();
		if (this.s != a.s) BigInteger.ZERO.subTo(r, r);
	}

	squareTo(r: BigInteger): void {
		const x = this.abs();
		let i = (r.t = 2 * x.t);
		while (--i >= 0) r.digits[i] = 0;
		for (i = 0; i < x.t - 1; ++i) {
			const c = x.am(i, x.digits[i], r, 2 * i, 0, 1);
			if (
				(r.digits[i + x.t] += x.am(
					i + 1,
					2 * x.digits[i],
					r,
					2 * i + 1,
					c,
					x.t - i - 1
				)) >= DV
			) {
				r.digits[i + x.t] -= DV;
				r.digits[i + x.t + 1] = 1;
			}
		}
		if (r.t > 0) r.digits[r.t - 1] += x.am(i, x.digits[i], r, 2 * i, 0, 1);
		r.s = 0;
		r.clamp();
	}

	divRemTo(
		m: BigInteger,
		q: BigInteger | null,
		r: BigInteger | null
	): void {
		const pm = m.abs();
		if (pm.t <= 0) return;
		const pt = this.abs();
		if (pt.t < pm.t) {
			if (q != null) q.fromInt(0);
			if (r != null) this.copyTo(r);
			return;
		}
		if (r == null) r = new BigInteger(null);
		const y = new BigInteger(null);
		const ts = this.s;
		const ms = m.s;
		const nsh = DB - nbits(pm.digits[pm.t - 1]);
		if (nsh > 0) {
			pm.lShiftTo(nsh, y);
			pt.lShiftTo(nsh, r);
		} else {
			pm.copyTo(y);
			pt.copyTo(r);
		}
		const ys = y.t;
		const y0 = y.digits[ys - 1];
		if (y0 == 0) return;
		const yt = y0 * (1 << F1) + (ys > 1 ? y.digits[ys - 2] >> F2 : 0);
		const d1 = FV / yt;
		const d2 = (1 << F1) / yt;
		const e = 1 << F2;
		let i = r.t;
		let j = i - ys;
		const t = q == null ? new BigInteger(null) : q;
		y.dlShiftTo(j, t);
		if (r.compareTo(t) >= 0) {
			r.digits[r.t++] = 1;
			r.subTo(t, r);
		}
		BigInteger.ONE.dlShiftTo(ys, t);
		t.subTo(y, y);
		while (y.t < ys) y.digits[y.t++] = 0;
		while (--j >= 0) {
			let qd =
				r.digits[--i] == y0
					? DM
					: Math.floor(r.digits[i] * d1 + (r.digits[i - 1] + e) * d2);
			if ((r.digits[i] += y.am(0, qd, r, j, 0, ys)) < qd) {
				y.dlShiftTo(j, t);
				r.subTo(t, r);
				while (r.digits[i] < --qd) r.subTo(t, r);
			}
		}
		if (q != null) {
			r.drShiftTo(ys, q);
			if (ts != ms) BigInteger.ZERO.subTo(q, q);
		}
		r.t = ys;
		r.clamp();
		if (nsh > 0) r.rShiftTo(nsh, r);
		if (ts < 0) BigInteger.ZERO.subTo(r, r);
	}

	mod(a: BigInteger): BigInteger {
		const r = new BigInteger(null);
		this.abs().divRemTo(a, null, r);
		if (this.s < 0 && r.compareTo(BigInteger.ZERO) > 0) a.subTo(r, r);
		return r;
	}

	invDigit(): number {
		if (this.t < 1) return 0;
		const x = this.digits[0];
		if ((x & 1) == 0) return 0;
		let y = x & 3;
		y = (y * (2 - (x & 0xf) * y)) & 0xf;
		y = (y * (2 - (x & 0xff) * y)) & 0xff;
		y = (y * (2 - (((x & 0xffff) * y) & 0xffff))) & 0xffff;
		y = (y * (2 - ((x * y) % DV))) % DV;
		return y > 0 ? DV - y : -y;
	}

	equals(a: BigInteger): boolean {
		return this.compareTo(a) == 0;
	}

	addTo(a: BigInteger, r: BigInteger): void {
		let i = 0;
		let c = 0;
		const m = Math.min(a.t, this.t);
		while (i < m) {
			c += this.digits[i] + a.digits[i];
			r.digits[i++] = c & DM;
			c >>= DB;
		}
		if (a.t < this.t) {
			c += a.s;
			while (i < this.t) {
				c += this.digits[i];
				r.digits[i++] = c & DM;
				c >>= DB;
			}
			c += this.s;
		} else {
			c += this.s;
			while (i < a.t) {
				c += a.digits[i];
				r.digits[i++] = c & DM;
				c >>= DB;
			}
			c += a.s;
		}
		r.s = c < 0 ? -1 : 0;
		if (c > 0) r.digits[i++] = c;
		else if (c < -1) r.digits[i++] = DV + c;
		r.t = i;
		r.clamp();
	}

	add(a: BigInteger): BigInteger {
		const r = new BigInteger(null);
		this.addTo(a, r);
		return r;
	}

	subtract(a: BigInteger): BigInteger {
		const r = new BigInteger(null);
		this.subTo(a, r);
		return r;
	}

	multiply(a: BigInteger): BigInteger {
		const r = new BigInteger(null);
		this.multiplyTo(a, r);
		return r;
	}

	divide(a: BigInteger): BigInteger {
		const r = new BigInteger(null);
		this.divRemTo(a, r, null);
		return r;
	}

	async modPow(e: BigInteger, m: BigInteger): Promise<BigInteger> {
		let i = e.bitLength();
		let k: number;
		let r = new BigInteger(null);
		r.fromInt(1);
		const z = new Montgomery(m);
		if (i <= 0) return r;
		else if (i < 18) k = 1;
		else if (i < 48) k = 3;
		else if (i < 144) k = 4;
		else if (i < 768) k = 5;
		else k = 6;

		const g: BigInteger[] = [];
		let n = 3;
		const k1 = k - 1;
		const km = (1 << k) - 1;
		g[1] = z.convert(this);
		if (k > 1) {
			const g2 = new BigInteger(null);
			z.sqrTo(g[1], g2);
			while (n <= km) {
				g[n] = new BigInteger(null);
				z.mulTo(g2, g[n - 2], g[n]);
				n += 2;
			}
		}

		let j = e.t - 1;
		let w: number;
		let is1 = true;
		let r2 = new BigInteger(null);
		let t: BigInteger;
		i = nbits(e.digits[j]) - 1;
		while (j >= 0) {
			if (i >= k1) w = (e.digits[j] >> (i - k1)) & km;
			else {
				w = (e.digits[j] & ((1 << (i + 1)) - 1)) << (k1 - i);
				if (j > 0) w |= e.digits[j - 1] >> (DB + i - k1);
			}

			n = k;
			while ((w & 1) == 0) {
				w >>= 1;
				--n;
			}
			if ((i -= n) < 0) {
				i += DB;
				--j;
			}
			if (is1) {
				g[w].copyTo(r);
				is1 = false;
			} else {
				while (n > 1) {
					z.sqrTo(r, r2);
					z.sqrTo(r2, r);
					n -= 2;
				}
				if (n > 0) z.sqrTo(r, r2);
				else {
					t = r;
					r = r2;
					r2 = t;
				}
				z.mulTo(r2, g[w], r);
			}

			while (j >= 0 && (e.digits[j] & (1 << i)) == 0) {
				z.sqrTo(r, r2);
				t = r;
				r = r2;
				r2 = t;
				if (--i < 0) {
					i = DB - 1;
					--j;
				}
			}
		}
		return z.revert(r);
	}
}
