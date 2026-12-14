// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

package neuronhub

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"syscall"
	"testing"
)

func fixtureBytes(t *testing.T, name string) []byte {
	t.Helper()

	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("prodigy: failed to locate test file")
	}

	data, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "fixtures", name))
	if err != nil {
		t.Fatalf("prodigy: read fixture %s: %v", name, err)
	}

	return data
}

func TestFixtureCredentialBundleDecode(t *testing.T) {
	bundle, err := DecodeCredentialBundle(fixtureBytes(t, "startup.credential_bundle.full.bin"))
	if err != nil {
		t.Fatalf("DecodeCredentialBundle: %v", err)
	}

	if bundle.BundleGeneration != 101 {
		t.Fatalf("bundle generation = %d, want 101", bundle.BundleGeneration)
	}
	if len(bundle.TLSIdentities) != 1 || bundle.TLSIdentities[0].Name != "demo-cert" {
		t.Fatalf("unexpected tls identities: %#v", bundle.TLSIdentities)
	}
	if len(bundle.APICredentials) != 1 || bundle.APICredentials[0].Metadata["scope"] != "demo" {
		t.Fatalf("unexpected api credentials: %#v", bundle.APICredentials)
	}
	if len(bundle.TLSResumptionSnapshots) != 1 ||
		bundle.TLSResumptionSnapshots[0].Generation != 103 ||
		bundle.TLSResumptionSnapshots[0].WormholeName != "public-api-quic" ||
		len(bundle.TLSResumptionSnapshots[0].KeyRing) != 1 {
		t.Fatalf("unexpected tls resumption snapshots: %#v", bundle.TLSResumptionSnapshots)
	}
}

func TestFixtureCredentialDeltaDecode(t *testing.T) {
	delta, err := DecodeCredentialDelta(fixtureBytes(t, "startup.credential_delta.full.bin"))
	if err != nil {
		t.Fatalf("DecodeCredentialDelta: %v", err)
	}

	if delta.BundleGeneration != 102 {
		t.Fatalf("bundle generation = %d, want 102", delta.BundleGeneration)
	}
	if len(delta.RemovedTLSNames) != 1 || delta.RemovedTLSNames[0] != "legacy-cert" {
		t.Fatalf("unexpected removed tls names: %#v", delta.RemovedTLSNames)
	}
	if len(delta.RemovedAPINames) != 1 || delta.RemovedAPINames[0] != "legacy-token" {
		t.Fatalf("unexpected removed api names: %#v", delta.RemovedAPINames)
	}
	if delta.Reason != "fixture-rotation" {
		t.Fatalf("reason = %q, want fixture-rotation", delta.Reason)
	}
	if len(delta.UpdatedResumptionSnapshots) != 1 ||
		delta.UpdatedResumptionSnapshots[0].Generation != 104 ||
		len(delta.RemovedResumptionWormholeNames) != 1 ||
		delta.RemovedResumptionWormholeNames[0] != "legacy-public-api-quic" {
		t.Fatalf(
			"unexpected tls resumption delta: updated=%#v removed=%#v",
			delta.UpdatedResumptionSnapshots,
			delta.RemovedResumptionWormholeNames)
	}
}

func TestFixtureContainerParametersDecode(t *testing.T) {
	params, err := DecodeContainerParameters(fixtureBytes(t, "startup.container_parameters.full.bin"))
	if err != nil {
		t.Fatalf("DecodeContainerParameters: %v", err)
	}

	if params.MemoryMB != 1536 {
		t.Fatalf("memory = %d, want 1536", params.MemoryMB)
	}
	if len(params.Advertises) != 1 || params.Advertises[0].Port != 24001 {
		t.Fatalf("unexpected advertises: %#v", params.Advertises)
	}
	if len(params.SubscriptionPairings) != 1 || params.SubscriptionPairings[0].ApplicationID != 0x2233 {
		t.Fatalf("unexpected subscription pairings: %#v", params.SubscriptionPairings)
	}
	if len(params.AdvertisementPairings) != 1 || params.AdvertisementPairings[0].ApplicationID != 0x3344 {
		t.Fatalf("unexpected advertisement pairings: %#v", params.AdvertisementPairings)
	}
	if params.DatacenterUniqueTag != 23 {
		t.Fatalf("datacenter tag = %d, want 23", params.DatacenterUniqueTag)
	}
	if params.CredentialBundle == nil || params.CredentialBundle.BundleGeneration != 101 {
		t.Fatalf("unexpected credential bundle: %#v", params.CredentialBundle)
	}
	if len(params.CredentialBundle.TLSResumptionSnapshots) != 1 {
		t.Fatalf("unexpected embedded tls resumption snapshots: %#v", params.CredentialBundle.TLSResumptionSnapshots)
	}
}

func TestFixtureFrames(t *testing.T) {
	frame, err := ParseMessageFrame(fixtureBytes(t, "frame.resource_delta.request_dedicated.bin"))
	if err != nil {
		t.Fatalf("ParseMessageFrame(resource_delta): %v", err)
	}
	if frame.Topic != ContainerTopicResourceDelta {
		t.Fatalf("topic = %d, want %d", frame.Topic, ContainerTopicResourceDelta)
	}
	if !bytes.Equal(frame.Payload, fixtureBytes(t, "payload.resource_delta.request_dedicated.bin")) {
		t.Fatalf("unexpected payload: %#v", frame.Payload)
	}

	statistics, err := ParseMessageFrame(fixtureBytes(t, "frame.statistics.demo.bin"))
	if err != nil {
		t.Fatalf("ParseMessageFrame(statistics): %v", err)
	}
	if statistics.Topic != ContainerTopicStatistics {
		t.Fatalf("statistics topic = %d, want %d", statistics.Topic, ContainerTopicStatistics)
	}
	if len(statistics.Payload) != 32 {
		t.Fatalf("statistics payload length = %d, want 32", len(statistics.Payload))
	}

	if got, err := BuildReadyFrame(ResizeAdoptionDeclaration{}); err != nil || string(got) != string(fixtureBytes(t, "frame.healthy.undeclared.bin")) {
		t.Fatalf("BuildReadyFrame(undeclared) mismatch: %v", err)
	}
	if got, err := BuildReadyFrame(ResizeAdoptionDeclaration{AcknowledgesResize: true, AdoptionTimeoutSeconds: 45}); err != nil || string(got) != string(fixtureBytes(t, "frame.healthy.declared.bin")) {
		t.Fatalf("BuildReadyFrame(declared) mismatch: %v", err)
	}
	runtimeReady, err := ParseMessageFrame(BuildRuntimeReadyFrame())
	if err != nil {
		t.Fatalf("ParseMessageFrame(runtimeReady): %v", err)
	}
	if runtimeReady.Topic != ContainerTopicRuntimeReady || len(runtimeReady.Payload) != 0 {
		t.Fatalf("unexpected runtime ready frame: %#v", runtimeReady)
	}
	if got := BuildStatisticsFrame([]MetricPair{{Key: 1, Value: 2}, {Key: 3, Value: 4}}); string(got) != string(fixtureBytes(t, "frame.statistics.demo.bin")) {
		t.Fatalf("BuildStatisticsFrame mismatch")
	}
	if got := BuildCredentialsRefreshAckFrame(); string(got) != string(fixtureBytes(t, "frame.credentials_refresh_ack.empty.bin")) {
		t.Fatalf("BuildCredentialsRefreshAckFrame mismatch")
	}
	credentialAck, err := ParseMessageFrame(BuildCredentialsRefreshAckPayloadFrame([]byte("PRDCAC01payload")))
	if err != nil || credentialAck.Topic != ContainerTopicCredentialsRefresh || string(credentialAck.Payload) != "PRDCAC01payload" {
		t.Fatalf("BuildCredentialsRefreshAckPayloadFrame mismatch")
	}
}

type recordingDispatch struct {
	DispatchBase
	wormholesPayloads [][]byte
}

func (dispatch *recordingDispatch) WormholesRefresh(_ *NeuronHub, payload []byte) {
	dispatch.wormholesPayloads = append(dispatch.wormholesPayloads, append([]byte(nil), payload...))
}

func TestFrameDecoderAndHandleFrame(t *testing.T) {
	params, err := DecodeContainerParameters(fixtureBytes(t, "startup.container_parameters.full.bin"))
	if err != nil {
		t.Fatalf("DecodeContainerParameters: %v", err)
	}

	hub, err := NewBorrowedNeuronHubFromParameters(DispatchBase{}, params)
	if err != nil {
		t.Fatalf("NewBorrowedNeuronHubFromParameters: %v", err)
	}

	ping := BuildMessageFrame(ContainerTopicPing, nil)
	var decoder FrameDecoder
	frames, err := decoder.Feed(ping[:5])
	if err != nil {
		t.Fatalf("Feed(partial): %v", err)
	}
	if len(frames) != 0 {
		t.Fatalf("partial feed yielded %d frames, want 0", len(frames))
	}

	frames, err = decoder.Feed(ping[5:])
	if err != nil {
		t.Fatalf("Feed(final): %v", err)
	}
	if len(frames) != 1 {
		t.Fatalf("final feed yielded %d frames, want 1", len(frames))
	}

	outbound, err := hub.HandleFrame(frames[0])
	if err != nil {
		t.Fatalf("HandleFrame: %v", err)
	}
	if len(outbound) != 1 || outbound[0].Topic != ContainerTopicPing || len(outbound[0].Payload) != 0 {
		t.Fatalf("unexpected outbound frames: %#v", outbound)
	}

	dispatch := &recordingDispatch{}
	hub, err = NewBorrowedNeuronHubFromParameters(dispatch, params)
	if err != nil {
		t.Fatalf("NewBorrowedNeuronHubFromParameters(recording): %v", err)
	}
	outbound, err = hub.HandleFrame(MessageFrame{Topic: ContainerTopicRuntimeReady})
	if err != nil {
		t.Fatalf("HandleFrame(runtimeReady): %v", err)
	}
	if len(outbound) != 0 {
		t.Fatalf("runtime ready yielded outbound frames: %#v", outbound)
	}
	outbound, err = hub.HandleFrame(MessageFrame{Topic: ContainerTopicWormholesRefresh, Payload: []byte("worm")})
	if err != nil {
		t.Fatalf("HandleFrame(wormholes): %v", err)
	}
	if len(outbound) != 0 || len(dispatch.wormholesPayloads) != 1 || string(dispatch.wormholesPayloads[0]) != "worm" {
		t.Fatalf("unexpected wormholes dispatch: outbound=%#v payloads=%#v", outbound, dispatch.wormholesPayloads)
	}
}

func TestPairingAddressHelpers(t *testing.T) {
	address := U128{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}

	target, err := (SubscriptionPairing{
		Address: address,
		Port:    17011,
	}).Target()
	if err != nil {
		t.Fatalf("SubscriptionPairing.Target: %v", err)
	}
	if target != netip.MustParseAddrPort("[2001:db8::1]:17011") {
		t.Fatalf("target = %v", target)
	}

	peer, err := (AdvertisementPairing{Address: address}).PeerAddr()
	if err != nil {
		t.Fatalf("AdvertisementPairing.PeerAddr: %v", err)
	}
	if peer != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("peer = %v", peer)
	}
}

type retirementDispatch struct {
	DispatchBase
	acknowledge bool
	applied     []StatefulMemberRetirement
}

func (dispatch *retirementDispatch) StatefulMemberRetired(_ *NeuronHub, retirement StatefulMemberRetirement) bool {
	dispatch.applied = append(dispatch.applied, retirement)
	return dispatch.acknowledge
}

func u128LE(high uint64, low uint64) U128 {
	var value U128
	binary.LittleEndian.PutUint64(value[0:8], low)
	binary.LittleEndian.PutUint64(value[8:16], high)
	return value
}

func TestStatefulMemberRetired(t *testing.T) {
	payload := fixtureBytes(t, "payload.stateful_member_retired.notice.bin")
	noticeFrame := fixtureBytes(t, "frame.stateful_member_retired.notice.bin")
	ackPayload := fixtureBytes(t, "payload.stateful_member_retired_ack.notice.bin")
	ackFrame := fixtureBytes(t, "frame.stateful_member_retired_ack.notice.bin")

	retirement, err := DecodeStatefulMemberRetirementPayload(payload)
	if err != nil {
		t.Fatalf("DecodeStatefulMemberRetirementPayload: %v", err)
	}
	want := StatefulMemberRetirement{
		Sequence:                 7,
		ApplicationID:            0x1234,
		DeploymentID:             0x1234000000000009,
		ContainerUUID:            u128LE(0xAA, 0x11),
		Address:                  u128LE(0xFD00000000000000, 0x22),
		ShardGroup:               3,
		ReplacementContainerUUID: u128LE(0xBB, 0x33),
		ReplacementAddress:       u128LE(0xFD00000000000000, 0x44),
	}
	if retirement != want {
		t.Fatalf("retirement = %#v, want %#v", retirement, want)
	}
	if got, err := BuildStatefulMemberRetiredAckPayload(retirement); err != nil || !bytes.Equal(got, ackPayload) {
		t.Fatalf("BuildStatefulMemberRetiredAckPayload = %x, %v", got, err)
	}
	if got, err := BuildStatefulMemberRetiredAckFrame(retirement); err != nil || !bytes.Equal(got, ackFrame) {
		t.Fatalf("BuildStatefulMemberRetiredAckFrame = %x, %v", got, err)
	}

	notice, err := ParseMessageFrame(noticeFrame)
	if err != nil {
		t.Fatalf("ParseMessageFrame(notice): %v", err)
	}
	if notice.Topic != ContainerTopicStatefulMemberRetired || ContainerTopicStatefulMemberRetired != 37 || !bytes.Equal(notice.Payload, payload) {
		t.Fatalf("unexpected notice frame: %#v", notice)
	}

	mutated := func(offset int, value []byte) []byte {
		out := append([]byte(nil), payload...)
		copy(out[offset:], value)
		return out
	}
	wrongVersion := mutated(0, []byte{2})
	rejects := map[string][]byte{
		"short":                       payload[:len(payload)-1],
		"long":                        append(append([]byte(nil), payload...), 0),
		"version":                     wrongVersion,
		"deployment application":      mutated(17, []byte{0x35, 0x12}),
		"zero sequence":               mutated(1, make([]byte, 8)),
		"max sequence":                mutated(1, bytes.Repeat([]byte{0xff}, 8)),
		"zero container":              mutated(19, make([]byte, 16)),
		"replacement equals retired":  mutated(55, payload[19:35]),
		"address without replacement": mutated(55, make([]byte, 16)),
	}
	for label, bad := range rejects {
		if _, err := DecodeStatefulMemberRetirementPayload(bad); err == nil {
			t.Fatalf("%s: decode accepted invalid notice", label)
		}
	}
	noReplacement, err := DecodeStatefulMemberRetirementPayload(mutated(55, make([]byte, 32)))
	if err != nil || noReplacement.ReplacementContainerUUID != (U128{}) {
		t.Fatalf("retirement without replacement: %#v, %v", noReplacement, err)
	}
	invalid := retirement
	invalid.Sequence = 0
	if _, err := BuildStatefulMemberRetiredAckPayload(invalid); err == nil {
		t.Fatalf("ack build accepted zero sequence")
	}
	invalid = retirement
	invalid.ContainerUUID = U128{}
	if _, err := BuildStatefulMemberRetiredAckPayload(invalid); err == nil {
		t.Fatalf("ack build accepted zero container")
	}

	params, err := DecodeContainerParameters(fixtureBytes(t, "startup.container_parameters.full.bin"))
	if err != nil {
		t.Fatalf("DecodeContainerParameters: %v", err)
	}

	// Returning true auto-emits the acknowledgement.
	auto := &retirementDispatch{acknowledge: true}
	hub, err := NewBorrowedNeuronHubFromParameters(auto, params)
	if err != nil {
		t.Fatalf("NewBorrowedNeuronHubFromParameters: %v", err)
	}
	outbound, err := hub.HandleFrame(notice)
	if err != nil {
		t.Fatalf("HandleFrame(notice): %v", err)
	}
	if len(outbound) != 1 || !bytes.Equal(BuildMessageFrame(outbound[0].Topic, outbound[0].Payload), ackFrame) {
		t.Fatalf("auto ack outbound = %#v", outbound)
	}
	if len(auto.applied) != 1 || auto.applied[0] != retirement {
		t.Fatalf("auto applied = %#v", auto.applied)
	}
	if _, err := hub.HandleFrame(MessageFrame{Topic: ContainerTopicStatefulMemberRetired, Payload: wrongVersion}); err == nil {
		t.Fatalf("HandleFrame accepted wrong version notice")
	}
	if len(auto.applied) != 1 {
		t.Fatalf("malformed notice reached dispatch")
	}

	// Topic 30 is Prodigy-internal and stays rejected; 37 is handled above.
	topic30 := BuildMessageFrame(ContainerTopicPing, nil)
	binary.LittleEndian.PutUint16(topic30[4:6], 30)
	frame30, err := ParseMessageFrame(topic30)
	if err != nil {
		t.Fatalf("ParseMessageFrame(topic30): %v", err)
	}
	if _, err := hub.HandleFrame(frame30); err == nil {
		t.Fatalf("HandleFrame accepted topic 30")
	}

	// Returning false emits nothing; the explicit acknowledgement sends the ack frame.
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	peer := fds[1]
	defer syscall.Close(peer)
	params.NeuronFD = int32(fds[0])
	manual := &retirementDispatch{acknowledge: false}
	hub, err = NewNeuronHubFromParameters(manual, params)
	if err != nil {
		t.Fatalf("NewNeuronHubFromParameters: %v", err)
	}
	defer hub.Close()
	outbound, err = hub.HandleFrame(notice)
	if err != nil || len(outbound) != 0 {
		t.Fatalf("manual HandleFrame = %#v, %v", outbound, err)
	}
	if len(manual.applied) != 1 || manual.applied[0] != retirement {
		t.Fatalf("manual applied = %#v", manual.applied)
	}
	if (DispatchBase{}).StatefulMemberRetired(hub, retirement) {
		t.Fatalf("DispatchBase acknowledged a retirement")
	}
	if err := hub.AcknowledgeStatefulMemberRetired(manual.applied[0]); err != nil {
		t.Fatalf("AcknowledgeStatefulMemberRetired: %v", err)
	}
	received := make([]byte, len(ackFrame)+16)
	n, err := syscall.Read(peer, received)
	if err != nil || !bytes.Equal(received[:n], ackFrame) {
		t.Fatalf("explicit ack = %x, %v", received[:max(n, 0)], err)
	}
}

type singleHolderEvent struct {
	service    uint64
	generation uint64
	isHolder   bool
}

type singleHolderRecorder struct {
	DispatchBase
	events []singleHolderEvent
}

func (recorder *singleHolderRecorder) SingleHolder(_ *NeuronHub, service uint64, generation uint64, isHolder bool) {
	recorder.events = append(recorder.events, singleHolderEvent{service, generation, isHolder})
}

func TestFixtureSingleHolder(t *testing.T) {
	const storeService = uint64(0x0102010000000001)
	payload := fixtureBytes(t, "payload.single_holder.holder.bin")
	frameBytes := fixtureBytes(t, "frame.single_holder.holder.bin")

	notice, err := DecodeSingleHolderNotice(payload)
	if err != nil {
		t.Fatalf("DecodeSingleHolderNotice: %v", err)
	}
	if notice != (SingleHolderNotice{Service: storeService, Generation: 7, IsHolder: true}) {
		t.Fatalf("unexpected notice: %#v", notice)
	}
	if !bytes.Equal(EncodeSingleHolderNotice(notice), payload) {
		t.Fatal("single holder notice encode mismatch")
	}
	if !bytes.Equal(BuildMessageFrame(ContainerTopicSingleHolder, payload), frameBytes) {
		t.Fatal("built single holder frame fixture mismatch")
	}
	frame, err := ParseMessageFrame(frameBytes)
	if err != nil {
		t.Fatalf("ParseMessageFrame: %v", err)
	}
	if frame.Topic != ContainerTopicSingleHolder || uint16(frame.Topic) != 38 || !bytes.Equal(frame.Payload, payload) {
		t.Fatalf("unexpected single holder frame: %#v", frame)
	}

	params, err := DecodeContainerParameters(fixtureBytes(t, "startup.container_parameters.full.bin"))
	if err != nil {
		t.Fatalf("DecodeContainerParameters: %v", err)
	}
	clientsService := params.Advertises[0].Service
	params.Advertises = append(params.Advertises, AdvertisedPort{Service: storeService, Port: 24002})
	recorder := &singleHolderRecorder{}
	hub, err := NewBorrowedNeuronHubFromParameters(recorder, params)
	if err != nil {
		t.Fatalf("NewBorrowedNeuronHubFromParameters: %v", err)
	}
	if state := hub.SingleHolderState(storeService); state != (SingleHolderState{}) {
		t.Fatalf("state before any notice = %#v", state)
	}

	if outbound, err := hub.HandleFrame(frame); err != nil || len(outbound) != 0 {
		t.Fatalf("HandleFrame = %#v, %v", outbound, err)
	}
	want := []singleHolderEvent{{storeService, 7, true}}
	if !reflect.DeepEqual(recorder.events, want) {
		t.Fatalf("events = %#v, want %#v", recorder.events, want)
	}
	held := SingleHolderState{Known: true, Generation: 7, IsHolder: true}
	if state := hub.SingleHolderState(storeService); state != held {
		t.Fatalf("store state = %#v, want %#v", state, held)
	}
	if state := hub.SingleHolderState(clientsService); state != (SingleHolderState{}) {
		t.Fatalf("clients state = %#v", state)
	}

	// Wrong size (17, 19), version 2, is_holder 2, generation 0, service 0.
	withByte := func(index int, value byte) []byte {
		bad := append([]byte(nil), payload...)
		bad[index] = value
		return bad
	}
	withZeroU64 := func(offset int) []byte {
		bad := append([]byte(nil), payload...)
		copy(bad[offset:offset+8], make([]byte, 8))
		return bad
	}
	rejected := [][]byte{
		append([]byte(nil), payload[:17]...),
		append(append([]byte(nil), payload...), 0),
		withByte(0, 2),
		withByte(17, 2),
		withZeroU64(9),
		withZeroU64(1),
	}
	for index, bad := range rejected {
		if _, err := DecodeSingleHolderNotice(bad); err == nil {
			t.Fatalf("malformed notice %d decoded", index)
		}
		if _, err := hub.HandleFrame(MessageFrame{Topic: ContainerTopicSingleHolder, Payload: bad}); err == nil {
			t.Fatalf("malformed notice %d handled", index)
		}
	}
	if len(recorder.events) != 1 {
		t.Fatalf("malformed notices dispatched: %#v", recorder.events)
	}
	if state := hub.SingleHolderState(storeService); state != held {
		t.Fatalf("malformed notices changed state: %#v", state)
	}

	// Latest wins: the ex-holder learns it lost the role.
	lost := append([]byte(nil), payload...)
	lost[9] = 8
	lost[17] = 0
	if _, err := hub.HandleFrame(MessageFrame{Topic: ContainerTopicSingleHolder, Payload: lost}); err != nil {
		t.Fatalf("lost notice: %v", err)
	}
	lostState := SingleHolderState{Known: true, Generation: 8, IsHolder: false}
	if state := hub.SingleHolderState(storeService); state != lostState {
		t.Fatalf("store state = %#v, want %#v", state, lostState)
	}

	// A service missing from the advertises table still delivers.
	lost[1] = 2
	if _, err := hub.HandleFrame(MessageFrame{Topic: ContainerTopicSingleHolder, Payload: lost}); err != nil {
		t.Fatalf("unlisted notice: %v", err)
	}
	if len(recorder.events) != 3 || recorder.events[2] != (singleHolderEvent{storeService + 1, 8, false}) {
		t.Fatalf("unlisted notice events = %#v", recorder.events)
	}
	if state := hub.SingleHolderState(storeService); state != lostState {
		t.Fatalf("unlisted notice changed the store state: %#v", state)
	}

	// A Dispatch without the optional SingleHolder method still tracks state.
	plain, err := NewBorrowedNeuronHubFromParameters(plainDispatch{}, params)
	if err != nil {
		t.Fatalf("NewBorrowedNeuronHubFromParameters: %v", err)
	}
	if _, err := plain.HandleFrame(frame); err != nil {
		t.Fatalf("plain HandleFrame: %v", err)
	}
	if state := plain.SingleHolderState(storeService); state != held {
		t.Fatalf("plain store state = %#v", state)
	}
}

// plainDispatch implements only Dispatch, as an application written before
// the single-holder notice existed would.
type plainDispatch struct{}

func (plainDispatch) EndOfDynamicArgs(*NeuronHub)                           {}
func (plainDispatch) BeginShutdown(*NeuronHub)                              {}
func (plainDispatch) AdvertisementPairing(*NeuronHub, AdvertisementPairing) {}
func (plainDispatch) SubscriptionPairing(*NeuronHub, SubscriptionPairing)   {}
func (plainDispatch) ResourceDelta(*NeuronHub, ResourceDelta)               {}
func (plainDispatch) CredentialsRefresh(*NeuronHub, CredentialDelta)        {}
func (plainDispatch) WormholesRefresh(*NeuronHub, []byte)                   {}
func (plainDispatch) MessageFromProdigy(*NeuronHub, []byte)                 {}

func (plainDispatch) StatefulMemberRetired(*NeuronHub, StatefulMemberRetirement) bool {
	return false
}

type resizeDispatch struct {
	DispatchBase
	requests []ResourceDelta
}

func (dispatch *resizeDispatch) ResourceDelta(_ *NeuronHub, delta ResourceDelta) {
	dispatch.requests = append(dispatch.requests, delta)
}

func resourceDeltaFixtureFrame(t *testing.T, name string) MessageFrame {
	t.Helper()
	return MessageFrame{Topic: ContainerTopicResourceDelta, Payload: fixtureBytes(t, "payload.resource_delta."+name+".bin")}
}

// readFrames reads from the Neuron's end until exactly count frames arrived.
func readFrames(t *testing.T, peer int, count int) []MessageFrame {
	t.Helper()
	var decoder FrameDecoder
	var frames []MessageFrame
	buffer := make([]byte, 4096)
	for len(frames) < count {
		n, err := syscall.Read(peer, buffer)
		if err != nil || n <= 0 {
			t.Fatalf("read frames: n=%d err=%v", n, err)
		}
		decoded, err := decoder.Feed(buffer[:n])
		if err != nil {
			t.Fatalf("decode frames: %v", err)
		}
		frames = append(frames, decoded...)
	}
	if len(frames) != count {
		t.Fatalf("read %d frames, want %d", len(frames), count)
	}
	return frames
}

func expectFrames(t *testing.T, label string, got []MessageFrame, want ...MessageFrame) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: %d frames, want %d: %#v", label, len(got), len(want), got)
	}
	for index := range want {
		if got[index].Topic != want[index].Topic || !bytes.Equal(got[index].Payload, want[index].Payload) {
			t.Fatalf("%s: frame %d = %d %x, want %d %x", label, index, got[index].Topic, got[index].Payload, want[index].Topic, want[index].Payload)
		}
	}
}

func TestResourceDeltaCodec(t *testing.T) {
	if ContainerTopicResourceDelta != 8 || ContainerTopicHealthy != 6 || ContainerTopicCredentialsRefresh != 12 {
		t.Fatalf("topic numbers moved: resourceDelta=%d healthy=%d credentialsRefresh=%d", ContainerTopicResourceDelta, ContainerTopicHealthy, ContainerTopicCredentialsRefresh)
	}

	requestBytes := fixtureBytes(t, "payload.resource_delta.request_dedicated.bin")
	if len(requestBytes) != 37 {
		t.Fatalf("request is %d bytes, want 37", len(requestBytes))
	}
	request, err := DecodeResourceDeltaPayload(requestBytes)
	want := ResourceDelta{
		Phase: ResourceDeltaPhaseRequest, DeltaID: 41, CPUMode: ResourceDeltaCPUModeDedicated,
		LogicalCores: 6, CPUMillis: 6000, MemoryMB: 2048, StorageMB: 8192, LowCPU: 2, HighCPU: 7,
		IsDownscale: false, GraceSeconds: 45, ReasonCode: ResourceDeltaReasonUnspecified,
	}
	if err != nil || request != want {
		t.Fatalf("request = %+v, %v", request, err)
	}
	shared, err := DecodeResourceDeltaPayload(fixtureBytes(t, "payload.resource_delta.request_shared.bin"))
	wantShared := ResourceDelta{
		Phase: ResourceDeltaPhaseRequest, DeltaID: 42, CPUMode: ResourceDeltaCPUModeShared,
		LogicalCores: 2, CPUMillis: 1500, MemoryMB: 1024, StorageMB: 4096, IsDownscale: true, GraceSeconds: 30,
	}
	if err != nil || shared != wantShared {
		t.Fatalf("shared request = %+v, %v", shared, err)
	}

	answers := map[string]ResourceDelta{
		"adopted":                    {Phase: ResourceDeltaPhaseAdopted, LogicalCores: 5, CPUMillis: 5000},
		"rejected_unspecified":       {Phase: ResourceDeltaPhaseRejected, ReasonCode: ResourceDeltaReasonUnspecified, Reason: "not now"},
		"rejected_relaunch_required": {Phase: ResourceDeltaPhaseRejected, ReasonCode: ResourceDeltaReasonRelaunchRequired, Reason: "caches sized at start"},
		"rejected_below_allocated":   {Phase: ResourceDeltaPhaseRejected, ReasonCode: ResourceDeltaReasonBelowAllocated, Reason: "storage below allocated"},
		"deferred":                   {Phase: ResourceDeltaPhaseDeferred, ReasonCode: ResourceDeltaReasonUnspecified, Reason: "workers quiescing"},
	}
	for name, answer := range answers {
		expected := want
		expected.Phase = answer.Phase
		expected.ReasonCode = answer.ReasonCode
		expected.Reason = answer.Reason
		if answer.LogicalCores != 0 {
			expected.LogicalCores = answer.LogicalCores
			expected.CPUMillis = answer.CPUMillis
		}
		decoded, err := DecodeResourceDeltaPayload(fixtureBytes(t, "payload.resource_delta."+name+".bin"))
		if err != nil || decoded != expected {
			t.Fatalf("%s = %+v, %v; want %+v", name, decoded, err, expected)
		}
	}
	for _, name := range []string{
		"payload.resource_delta.request_dedicated.bin",
		"payload.resource_delta.request_shared.bin",
		"payload.resource_delta.adopted.bin",
		"payload.resource_delta.rejected_unspecified.bin",
		"payload.resource_delta.rejected_relaunch_required.bin",
		"payload.resource_delta.rejected_below_allocated.bin",
		"payload.resource_delta.deferred.bin",
	} {
		fixture := fixtureBytes(t, name)
		decoded, err := DecodeResourceDeltaPayload(fixture)
		if err != nil {
			t.Fatalf("decode %s: %v", name, err)
		}
		encoded, err := EncodeResourceDeltaPayload(decoded)
		if err != nil || !bytes.Equal(encoded, fixture) {
			t.Fatalf("encode %s = %x, %v; want %x", name, encoded, err, fixture)
		}
	}
	for payloadName, frameName := range map[string]string{
		"payload.resource_delta.request_dedicated.bin":        "frame.resource_delta.request_dedicated.bin",
		"payload.resource_delta.adopted.bin":                  "frame.resource_delta.adopted.bin",
		"payload.resource_delta.rejected_below_allocated.bin": "frame.resource_delta.rejected_below_allocated.bin",
		"payload.resource_delta.deferred.bin":                 "frame.resource_delta.deferred.bin",
	} {
		decoded, _ := DecodeResourceDeltaPayload(fixtureBytes(t, payloadName))
		frame, err := BuildResourceDeltaFrame(decoded)
		if err != nil || !bytes.Equal(frame, fixtureBytes(t, frameName)) {
			t.Fatalf("frame %s mismatch: %v", frameName, err)
		}
	}

	declared, err := DecodeResizeAdoptionDeclaration(fixtureBytes(t, "payload.healthy.declared.bin"))
	if err != nil || declared != (ResizeAdoptionDeclaration{AcknowledgesResize: true, AdoptionTimeoutSeconds: 45}) {
		t.Fatalf("declared = %+v, %v", declared, err)
	}
	undeclared, err := DecodeResizeAdoptionDeclaration(fixtureBytes(t, "payload.healthy.undeclared.bin"))
	if err != nil || undeclared != (ResizeAdoptionDeclaration{AcknowledgesResize: false, AdoptionTimeoutSeconds: 30}) {
		t.Fatalf("undeclared = %+v, %v", undeclared, err)
	}
	if _, err := EncodeResizeAdoptionDeclaration(ResizeAdoptionDeclaration{AcknowledgesResize: true, AdoptionTimeoutSeconds: 601}); err == nil {
		t.Fatalf("encoded a 601 s timeout")
	}

	// Malformed requests: old version, zero DeltaID, a reason code on a
	// request, a shared CPU range, an inverted dedicated range, trailing and
	// missing bytes.
	mutated := func(mutate func([]byte)) []byte {
		output := append([]byte(nil), requestBytes...)
		mutate(output)
		return output
	}
	malformed := [][]byte{
		mutated(func(b []byte) { b[0] = 1 }),
		mutated(func(b []byte) { binary.LittleEndian.PutUint64(b[2:10], 0) }),
		mutated(func(b []byte) { b[34] = 1 }),
		mutated(func(b []byte) { b[10] = 1 }),
		mutated(func(b []byte) { binary.LittleEndian.PutUint16(b[25:27], 9) }),
		append(append([]byte(nil), requestBytes...), 0),
		requestBytes[:36],
	}
	for index, payload := range malformed {
		if _, err := DecodeResourceDeltaPayload(payload); err == nil {
			t.Fatalf("malformed request %d decoded", index)
		}
	}
	long := want
	long.Phase = ResourceDeltaPhaseRejected
	long.Reason = string(bytes.Repeat([]byte{'x'}, 257))
	if _, err := EncodeResourceDeltaPayload(long); err == nil {
		t.Fatalf("encoded a 257-byte reason")
	}

	// Topic 11 carried the retired resource delta ack and is rejected.
	topic11 := BuildMessageFrame(ContainerTopicPing, nil)
	binary.LittleEndian.PutUint16(topic11[4:6], 11)
	frame11, err := ParseMessageFrame(topic11)
	if err != nil {
		t.Fatalf("ParseMessageFrame(topic11): %v", err)
	}
	hub, err := NewBorrowedNeuronHubFromParameters(DispatchBase{}, ContainerParameters{})
	if err != nil {
		t.Fatalf("NewBorrowedNeuronHubFromParameters: %v", err)
	}
	if _, err := hub.HandleFrame(frame11); err == nil {
		t.Fatalf("HandleFrame accepted topic 11")
	}
}

func TestResourceDeltaAdoption(t *testing.T) {
	startup, err := DecodeContainerParameters(fixtureBytes(t, "startup.container_parameters.full.bin"))
	if err != nil {
		t.Fatalf("DecodeContainerParameters: %v", err)
	}
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	peer := fds[1]
	defer syscall.Close(peer)
	declaredReady := MessageFrame{Topic: ContainerTopicHealthy, Payload: fixtureBytes(t, "payload.healthy.declared.bin")}

	// Declared: the handler answers; each answer goes out once and comes back
	// after every ready frame and on a repeated request.
	params := startup
	params.NeuronFD = int32(fds[0])
	dispatch := &resizeDispatch{}
	hub, err := NewNeuronHubFromParameters(dispatch, params)
	if err != nil {
		t.Fatalf("NewNeuronHubFromParameters: %v", err)
	}
	defer hub.Close()
	if hub.DeclareResizeAdoption(0) == nil || hub.DeclareResizeAdoption(601) == nil {
		t.Fatalf("accepted an out-of-range adoption timeout")
	}
	if err := hub.DeclareResizeAdoption(45); err != nil {
		t.Fatalf("DeclareResizeAdoption: %v", err)
	}
	if err := hub.SignalReady(); err != nil {
		t.Fatalf("SignalReady: %v", err)
	}
	expectFrames(t, "first ready", readFrames(t, peer, 1), declaredReady)
	if hub.AdoptResourceDelta(41, 6, 6000, 2048, 8192) == nil {
		t.Fatalf("adopted with no pending request")
	}

	outbound, err := hub.HandleFrame(resourceDeltaFixtureFrame(t, "request_dedicated"))
	if err != nil || len(outbound) != 0 {
		t.Fatalf("request = %#v, %v", outbound, err)
	}
	request, _ := DecodeResourceDeltaPayload(fixtureBytes(t, "payload.resource_delta.request_dedicated.bin"))
	if len(dispatch.requests) != 1 || dispatch.requests[0] != request {
		t.Fatalf("dispatched requests = %+v", dispatch.requests)
	}
	if hub.Parameters.MemoryMB != startup.MemoryMB {
		t.Fatalf("declared hub applied the request before an answer")
	}
	if hub.AdoptResourceDelta(40, 6, 6000, 2048, 8192) == nil {
		t.Fatalf("adopted a deltaID that is not pending")
	}
	steps := []struct {
		name   string
		answer func() error
	}{
		{"rejected_unspecified", func() error { return hub.RejectResourceDelta(41, "not now", ResourceDeltaReasonUnspecified) }},
		{"rejected_relaunch_required", func() error {
			return hub.RejectResourceDelta(41, "caches sized at start", ResourceDeltaReasonRelaunchRequired)
		}},
		{"rejected_below_allocated", func() error {
			return hub.RejectResourceDelta(41, "storage below allocated", ResourceDeltaReasonBelowAllocated)
		}},
		{"deferred", func() error { return hub.DeferResourceDelta(41, "workers quiescing", ResourceDeltaReasonUnspecified) }},
		{"adopted", func() error { return hub.AdoptResourceDelta(41, 5, 5000, 2048, 8192) }},
	}
	for _, step := range steps {
		if err := step.answer(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		expectFrames(t, step.name, readFrames(t, peer, 1), resourceDeltaFixtureFrame(t, step.name))
	}
	if hub.Parameters.LogicalCores != 5 || hub.Parameters.MemoryMB != 2048 || hub.Parameters.StorageMB != 8192 ||
		hub.Parameters.LowCPU != 2 || hub.Parameters.HighCPU != 7 {
		t.Fatalf("adopted parameters = %+v", hub.Parameters)
	}

	// A new connection: the ready frame, then the latest answer.
	if err := hub.SignalReady(); err != nil {
		t.Fatalf("SignalReady: %v", err)
	}
	expectFrames(t, "ready after adoption", readFrames(t, peer, 2), declaredReady, resourceDeltaFixtureFrame(t, "adopted"))
	// The Neuron re-sends the pending request: same DeltaID, same resize.
	outbound, err = hub.HandleFrame(resourceDeltaFixtureFrame(t, "request_dedicated"))
	if err != nil {
		t.Fatalf("repeated request: %v", err)
	}
	expectFrames(t, "repeated request", outbound, resourceDeltaFixtureFrame(t, "adopted"))
	if len(dispatch.requests) != 1 {
		t.Fatalf("repeated request was dispatched again")
	}
	// A reply-phase frame from the Neuron is ignored.
	outbound, err = hub.HandleFrame(resourceDeltaFixtureFrame(t, "deferred"))
	if err != nil || len(outbound) != 0 {
		t.Fatalf("reply-phase frame = %#v, %v", outbound, err)
	}

	// A new DeltaID replaces the pending one and clears the old answer.
	outbound, err = hub.HandleFrame(resourceDeltaFixtureFrame(t, "request_shared"))
	if err != nil || len(outbound) != 0 || len(dispatch.requests) != 2 {
		t.Fatalf("shared request = %#v, %v, %d", outbound, err, len(dispatch.requests))
	}
	if hub.AdoptResourceDelta(41, 5, 5000, 2048, 8192) == nil {
		t.Fatalf("adopted the replaced deltaID")
	}
	if err := hub.SignalReady(); err != nil {
		t.Fatalf("SignalReady: %v", err)
	}
	expectFrames(t, "ready after new request", readFrames(t, peer, 1), declaredReady)
	if err := hub.AdoptResourceDelta(42, 2, 1500, 1024, 4096); err != nil {
		t.Fatalf("adopt shared: %v", err)
	}
	sharedAnswer, err := DecodeResourceDeltaPayload(readFrames(t, peer, 1)[0].Payload)
	shared, _ := DecodeResourceDeltaPayload(fixtureBytes(t, "payload.resource_delta.request_shared.bin"))
	shared.Phase = ResourceDeltaPhaseAdopted
	if err != nil || sharedAnswer != shared {
		t.Fatalf("shared answer = %+v, %v", sharedAnswer, err)
	}
	if hub.Parameters.LogicalCores != 2 || hub.Parameters.LowCPU != 2 || hub.Parameters.HighCPU != 7 {
		t.Fatalf("shared adoption parameters = %+v", hub.Parameters)
	}

	// Undeclared: the ready frame says so, the Neuron's step completes the
	// resize and the parameters follow the request.
	undeclaredFDs, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	undeclaredPeer := undeclaredFDs[1]
	defer syscall.Close(undeclaredPeer)
	undeclaredParams := startup
	undeclaredParams.NeuronFD = int32(undeclaredFDs[0])
	undeclaredDispatch := &resizeDispatch{}
	undeclared, err := NewNeuronHubFromParameters(undeclaredDispatch, undeclaredParams)
	if err != nil {
		t.Fatalf("NewNeuronHubFromParameters(undeclared): %v", err)
	}
	defer undeclared.Close()
	if err := undeclared.SignalReady(); err != nil {
		t.Fatalf("SignalReady(undeclared): %v", err)
	}
	expectFrames(t, "undeclared ready", readFrames(t, undeclaredPeer, 1), MessageFrame{Topic: ContainerTopicHealthy, Payload: fixtureBytes(t, "payload.healthy.undeclared.bin")})
	outbound, err = undeclared.HandleFrame(resourceDeltaFixtureFrame(t, "request_dedicated"))
	if err != nil || len(outbound) != 0 || len(undeclaredDispatch.requests) != 1 {
		t.Fatalf("undeclared request = %#v, %v", outbound, err)
	}
	if undeclared.Parameters.LogicalCores != 6 || undeclared.Parameters.MemoryMB != 2048 || undeclared.Parameters.StorageMB != 8192 ||
		undeclared.Parameters.LowCPU != 2 || undeclared.Parameters.HighCPU != 7 {
		t.Fatalf("undeclared parameters = %+v", undeclared.Parameters)
	}
}
