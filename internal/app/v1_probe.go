package app

// registerV1Probe is the slot of package D: probe order wiring (internal/probewire); also removes the probe.enabled refusal in app.go.
// Reserved by the P0 base; it does nothing yet. See v1Wiring for what it may use and add.
func registerV1Probe(w *v1Wiring) error {
	_ = w
	return nil
}
