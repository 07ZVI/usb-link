package ncm

import "fmt"

// Pack already-ready frames by their actual encoded size, without waiting for
// more packets. A short TCP tail must not reduce all its neighbours to the
// worst-case count for a 9000/16000-byte frame.
type BatchSizes struct {
	parameters Parameters
	requested  int
	FrameLimit int
}

func NewBatchSizes(p Parameters, requested int, maxFrame int) (BatchSizes, error) {
	b := BatchSizes{parameters: p, requested: requested}
	for i, size := range []int{1514, 9014, 16014} {
		if size > maxFrame {
			break
		}
		_, err := BatchLimit(p, size, requested)
		if err != nil {
			if i == 0 {
				return b, err
			}
			break
		}
		b.FrameLimit = size
	}
	return b, nil
}
func (b BatchSizes) Limit(frames [][]byte) (int, error) {
	return b.limit(len(frames), func(i int) int { return len(frames[i]) }, 14)
}

func (b BatchSizes) LimitIPv4(packets [][]byte) (int, error) {
	return b.limit(len(packets), func(i int) int { return 14 + len(packets[i]) }, 34)
}

func (b BatchSizes) limit(total int, frameLen func(int) int, minLen int) (int, error) {
	if total == 0 {
		return 0, fmt.Errorf("empty batch")
	}
	p := b.parameters
	maximum := min(total, b.requested)
	if p.OutDatagrams != 0 {
		maximum = min(maximum, int(p.OutDatagrams))
	}
	for i := 0; i < total; i++ {
		n := frameLen(i)
		if n < minLen || n > b.FrameLimit {
			return 0, fmt.Errorf("frame exceeds verified transport capacity: %d", n)
		}
	}
	limit := int(min(uint32(MaxNTB), p.OutMax))
	alignment, divisor, remainder := int(p.OutAlignment), int(p.OutDivisor), int(p.OutRemainder)
	ndp := (12 + alignment - 1) / alignment * alignment
	fitting := 0
	for count := 1; count <= maximum; count++ {
		cursor := ndp + 8 + 4*(count+1)
		for i := 0; i < count; i++ {
			cursor += (remainder - (cursor+14)%divisor + divisor) % divisor
			cursor += frameLen(i)
		}
		if cursor > limit {
			break
		}
		fitting = count
	}
	if fitting == 0 {
		return 0, fmt.Errorf("first frame exceeds NTB capacity")
	}
	return fitting, nil
}
