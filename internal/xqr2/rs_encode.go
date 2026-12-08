package xqr2

import "errors"

var (
	gfExp    [512]byte
	gfLog    [256]byte
	rsGen32  []byte
	rsGen207 []byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if (x & 0x100) != 0 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
	rsGen32 = rsGenPoly(32)
	rsGen207 = rsGenPoly(207)
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func gfInv(a byte) (byte, error) {
	if a == 0 {
		return 0, errors.New("gf zero inversion")
	}
	return gfExp[255-int(gfLog[a])], nil
}

func gfPolyMul(p, q []byte) []byte {
	r := make([]byte, len(p)+len(q)-1)
	for i := 0; i < len(p); i++ {
		if p[i] == 0 {
			continue
		}
		for j := 0; j < len(q); j++ {
			r[i+j] ^= gfMul(p[i], q[j])
		}
	}
	return r
}

func gfPolyEval(p []byte, x byte) byte {
	y := p[0]
	for i := 1; i < len(p); i++ {
		y = gfMul(y, x) ^ p[i]
	}
	return y
}

func rsGenPoly(nsym int) []byte {
	g := []byte{1}
	for i := 0; i < nsym; i++ {
		g = gfPolyMul(g, []byte{1, gfExp[i]})
	}
	return g
}

func rsEncodeBlock(msg []byte, nsym int, gen []byte) []byte {
	out := make([]byte, len(msg)+nsym)
	copy(out, msg)
	for i := 0; i < len(msg); i++ {
		c := out[i]
		if c != 0 {
			for j := 1; j < len(gen); j++ {
				out[i+j] ^= gfMul(gen[j], c)
			}
		}
	}
	copy(out, msg)
	return out
}

func rsEncodedLen(rawLen int) int {
	if rawLen == 0 {
		return 0
	}
	return rawLen + ((rawLen+222)/223)*32
}

func rsEncodeInterleaved(raw []byte) []byte {
	L := len(raw)
	if L == 0 {
		return nil
	}
	out := make([]byte, rsEncodedLen(L))
	inOff, outOff := 0, 0
	for inOff < L {
		stripeRaw := L - inOff
		if stripeRaw > 256*223 {
			stripeRaw = 256 * 223
		}
		var cws [][]byte
		for p := 0; p < stripeRaw; p += 223 {
			end := p + 223
			if end > stripeRaw {
				end = stripeRaw
			}
			cws = append(cws, rsEncodeBlock(raw[inOff+p:inOff+end], 32, rsGen32))
		}
		maxCol := len(cws[0])
		for col := 0; col < maxCol; col++ {
			for j := 0; j < len(cws); j++ {
				if col < len(cws[j]) {
					out[outOff] = cws[j][col]
					outOff++
				}
			}
		}
		inOff += stripeRaw
	}
	return out
}
