package xqr2

import "errors"

func rsDecodeBlock(cw []byte, nsym int) ([]byte, int, error) {
	n := len(cw)
	synd := make([]byte, nsym)
	hasErr := false
	for i := 0; i < nsym; i++ {
		v := gfPolyEval(cw, gfExp[i])
		synd[i] = v
		if v != 0 {
			hasErr = true
		}
	}
	if !hasErr {
		out := make([]byte, n-nsym)
		copy(out, cw[:n-nsym])
		return out, 0, nil
	}
	errLoc := []byte{1}
	oldLoc := []byte{1}
	for i := 0; i < nsym; i++ {
		delta := synd[i]
		for j := 1; j < len(errLoc); j++ {
			delta ^= gfMul(errLoc[j], synd[i-j])
		}
		nextOld := make([]byte, len(oldLoc)+1)
		copy(nextOld[1:], oldLoc)
		oldLoc = nextOld
		if delta != 0 {
			if len(oldLoc) > len(errLoc) {
				newLoc := make([]byte, len(oldLoc))
				for j := 0; j < len(oldLoc); j++ {
					newLoc[j] = gfMul(oldLoc[j], delta)
				}
				invD, err := gfInv(delta)
				if err != nil {
					return nil, 0, err
				}
				nextOld2 := make([]byte, len(errLoc))
				for j := 0; j < len(errLoc); j++ {
					nextOld2[j] = gfMul(errLoc[j], invD)
				}
				oldLoc = nextOld2
				errLoc = newLoc
			}
			maxL := len(errLoc)
			if len(oldLoc) > maxL {
				maxL = len(oldLoc)
			}
			comb := make([]byte, maxL)
			copy(comb, errLoc)
			for j := 0; j < len(oldLoc); j++ {
				comb[j] ^= gfMul(oldLoc[j], delta)
			}
			errLoc = comb
		}
	}
	for len(errLoc) > 1 && errLoc[len(errLoc)-1] == 0 {
		errLoc = errLoc[:len(errLoc)-1]
	}
	errs := len(errLoc) - 1
	if errs == 0 || errs*2 > nsym {
		return nil, 0, errors.New("rs uncorrectable corruption")
	}
	var errPos []int
	for pos := 0; pos < n; pos++ {
		deg := n - 1 - pos
		xInv := gfExp[(255-(deg%255))%255]
		sum, xPow := errLoc[0], xInv
		for j := 1; j < len(errLoc); j++ {
			sum ^= gfMul(errLoc[j], xPow)
			xPow = gfMul(xPow, xInv)
		}
		if sum == 0 {
			errPos = append(errPos, pos)
		}
	}
	if len(errPos) != errs {
		return nil, 0, errors.New("rs chien search mismatch")
	}
	omega := make([]byte, nsym)
	for i := 0; i < nsym; i++ {
		var acc byte
		for j := 0; j < len(errLoc) && j <= i; j++ {
			acc ^= gfMul(errLoc[j], synd[i-j])
		}
		omega[i] = acc
	}
	fixed := make([]byte, n)
	copy(fixed, cw)
	for _, pos := range errPos {
		deg := n - 1 - pos
		xk := gfExp[deg%255]
		xInv := gfExp[(255-(deg%255))%255]
		num, xPow := omega[0], xInv
		for j := 1; j < len(omega); j++ {
			num ^= gfMul(omega[j], xPow)
			xPow = gfMul(xPow, xInv)
		}
		var den byte
		x2 := byte(1)
		xInv2 := gfMul(xInv, xInv)
		for j := 1; j < len(errLoc); j += 2 {
			den ^= gfMul(errLoc[j], x2)
			x2 = gfMul(x2, xInv2)
		}
		invDen, err := gfInv(den)
		if err != nil {
			return nil, 0, err
		}
		fixed[pos] ^= gfMul(gfMul(xk, num), invDen)
	}
	for i := 0; i < nsym; i++ {
		if gfPolyEval(fixed, gfExp[i]) != 0 {
			return nil, 0, errors.New("rs post-repair syndrome check failed")
		}
	}
	return fixed[:n-nsym], errs, nil
}

func rsDecodeInterleaved(enc []byte, expectedRawLen int) ([]byte, int, error) {
	if expectedRawLen == 0 {
		return nil, 0, nil
	}
	if len(enc) != rsEncodedLen(expectedRawLen) {
		return nil, 0, errors.New("rs stream size mismatch")
	}
	out := make([]byte, expectedRawLen)
	inOff, outOff, repaired := 0, 0, 0
	for outOff < expectedRawLen {
		stripeRaw := expectedRawLen - outOff
		if stripeRaw > 256*223 {
			stripeRaw = 256 * 223
		}
		B := (stripeRaw + 222) / 223
		cws := make([][]byte, B)
		for j := 0; j < B; j++ {
			k := 223
			if j == B-1 {
				k = stripeRaw - j*223
			}
			cws[j] = make([]byte, k+32)
		}
		maxCol := len(cws[0])
		for col := 0; col < maxCol; col++ {
			for j := 0; j < B; j++ {
				if col < len(cws[j]) {
					cws[j][col] = enc[inOff]
					inOff++
				}
			}
		}
		for j := 0; j < B; j++ {
			dec, rep, err := rsDecodeBlock(cws[j], 32)
			if err != nil {
				return nil, 0, err
			}
			repaired += rep
			copy(out[outOff:], dec)
			outOff += len(dec)
		}
	}
	return out, repaired, nil
}
