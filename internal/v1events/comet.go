package v1events

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// rawEvent is one ABCI event of a block as CometBFT's JSON-RPC returns it,
// with its position in the block.
type rawEvent struct {
	pos        Position
	typ        string
	attributes []rawAttribute
}

type rawAttribute struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type cometEvent struct {
	Type       string         `json:"type"`
	Attributes []rawAttribute `json:"attributes"`
}

// cometReader reads blocks from a CometBFT RPC endpoint: /header for the tip
// and the chain id (/status on a node without it), /block_results for the tx and finalize_block events. It
// is the nexus counterpart of cortex internal/chainclient/comet_events.go,
// reduced to what the V1 event bus needs (no /block read: events are named by
// position, not by transaction hash).
type cometReader struct {
	rpcURL      string
	http        *http.Client
	concurrency int
}

// retryableError marks a transport failure or a 5xx/429 answer: the next poll
// tries again.
type retryableError struct{ err error }

func (e retryableError) Error() string { return e.err.Error() }
func (e retryableError) Unwrap() error { return e.err }

// status returns the block store height and the chain id. The newest /header
// carries both. /status answers the same two but loads the validator set for
// it, which CometBFT stores in full once every 100000 blocks and rolls forward
// from there on each call.
func (c *cometReader) status(ctx context.Context) (height uint64, chainID string, err error) {
	var latest struct {
		Result struct {
			Header struct {
				ChainID string `json:"chain_id"`
				Height  string `json:"height"`
			} `json:"header"`
		} `json:"result"`
	}
	if err := c.get(ctx, "/header", nil, &latest); err == nil {
		header := latest.Result.Header
		if height, err := strconv.ParseUint(header.Height, 10, 64); err == nil && height != 0 && header.ChainID != "" {
			return height, strings.TrimSpace(header.ChainID), nil
		}
	} else if retryable := (retryableError{}); errors.As(err, &retryable) {
		return 0, "", err
	}
	var response struct {
		Result struct {
			NodeInfo struct {
				Network string `json:"network"`
			} `json:"node_info"`
			SyncInfo struct {
				LatestBlockHeight string `json:"latest_block_height"`
			} `json:"sync_info"`
		} `json:"result"`
	}
	if err := c.get(ctx, "/status", nil, &response); err != nil {
		return 0, "", err
	}
	height, err = strconv.ParseUint(response.Result.SyncInfo.LatestBlockHeight, 10, 64)
	if err != nil || height == 0 {
		return 0, "", fmt.Errorf("v1events: invalid CometBFT latest block height %q", response.Result.SyncInfo.LatestBlockHeight)
	}
	return height, strings.TrimSpace(response.Result.NodeInfo.Network), nil
}

// blockEvents returns the events of the successful transactions of a block,
// then its finalize_block events, in that order. A failed transaction's events
// are skipped: its state changes were reverted.
func (c *cometReader) blockEvents(ctx context.Context, height uint64) ([]rawEvent, error) {
	query := url.Values{"height": []string{strconv.FormatUint(height, 10)}}
	var response struct {
		Result struct {
			Height     string `json:"height"`
			TxsResults []struct {
				Code   uint32       `json:"code"`
				Events []cometEvent `json:"events"`
			} `json:"txs_results"`
			FinalizeBlockEvents []cometEvent `json:"finalize_block_events"`
			// CometBFT before 0.38 had no finalize_block_events.
			BeginBlockEvents []cometEvent `json:"begin_block_events"`
			EndBlockEvents   []cometEvent `json:"end_block_events"`
		} `json:"result"`
	}
	if err := c.get(ctx, "/block_results", query, &response); err != nil {
		return nil, err
	}
	if response.Result.Height != strconv.FormatUint(height, 10) {
		return nil, fmt.Errorf("v1events: CometBFT block results height %q does not match requested %d", response.Result.Height, height)
	}
	var out []rawEvent
	for txIndex, result := range response.Result.TxsResults {
		if result.Code != 0 {
			continue
		}
		for eventIndex, ev := range result.Events {
			out = append(out, rawEvent{
				pos: Position{Height: height, TxIndex: uint32(txIndex), EventIndex: uint32(eventIndex)},
				typ: ev.Type, attributes: ev.Attributes,
			})
		}
	}
	block := response.Result.FinalizeBlockEvents
	if len(block) == 0 {
		block = append(append([]cometEvent(nil), response.Result.BeginBlockEvents...), response.Result.EndBlockEvents...)
	}
	for eventIndex, ev := range block {
		out = append(out, rawEvent{
			pos: Position{Height: height, TxIndex: BlockEventsTxIndex, EventIndex: uint32(eventIndex)},
			typ: ev.Type, attributes: ev.Attributes,
		})
	}
	return out, nil
}

// readBlocks reads [start, end] with up to concurrency reads in flight and
// returns the blocks in height order. On a failure it returns the contiguous
// prefix of blocks read before the first height that failed (never a block past
// a hole: the cursor only moves forward) together with the error.
func (c *cometReader) readBlocks(parent context.Context, start, end uint64) ([][]rawEvent, error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	blocks := make([][]rawEvent, end-start+1)
	read := make([]bool, len(blocks))
	heights := make(chan uint64)
	stop := make(chan struct{})
	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	workers := c.concurrency
	if workers <= 0 {
		workers = 1
	}
	for i := 0; i < workers && i < len(blocks); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for height := range heights {
				events, err := c.blockEvents(ctx, height)
				if err != nil {
					errOnce.Do(func() { firstErr = err; close(stop) })
					continue
				}
				blocks[height-start] = events
				read[height-start] = true
			}
		}()
	}
feed:
	for height := start; height <= end; height++ {
		select {
		case heights <- height:
		case <-stop:
			break feed
		case <-ctx.Done():
			break feed
		}
	}
	close(heights)
	wg.Wait()
	if firstErr == nil {
		firstErr = ctx.Err()
	}
	if firstErr != nil {
		if parent.Err() != nil {
			return nil, firstErr
		}
		prefix := 0
		for prefix < len(read) && read[prefix] {
			prefix++
		}
		return blocks[:prefix], firstErr
	}
	return blocks, nil
}

func (c *cometReader) get(ctx context.Context, path string, query url.Values, out any) error {
	rawURL := c.rpcURL + path
	if len(query) > 0 {
		rawURL += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fmt.Errorf("v1events: create CometBFT request: %w", err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return retryableError{err: fmt.Errorf("v1events: CometBFT %s request failed: %w", path, err)}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		err := fmt.Errorf("v1events: CometBFT %s returned %s: %s", path, resp.Status, strings.Join(strings.Fields(string(body)), " "))
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			return retryableError{err: err}
		}
		return err
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return retryableError{err: fmt.Errorf("v1events: decode CometBFT %s response: %w", path, err)}
	}
	return nil
}

// base64Text reads an attribute key or value that CometBFT 0.34 returned as
// base64. CometBFT 0.38 and later return plain strings, which are used as is;
// the base64 reading is tried only when the plain attributes do not form a
// typed event (see decodeTyped).
func base64Text(raw string) (string, bool) {
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || !utf8.Valid(decoded) {
		return "", false
	}
	return string(decoded), true
}
