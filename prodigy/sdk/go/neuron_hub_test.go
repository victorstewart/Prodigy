// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

package neuronhub

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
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

// The canonical fixture values every SDK asserts.
const (
	canonicalPairingToken = uint64(0x0003010000000003)
	canonicalDeploymentID = uint64(0x0005000000000009)
)

func ascending(first byte) U128 {
	var value U128
	for index := range value {
		value[index] = first + byte(index)
	}
	return value
}

func canonicalSubscription() SubscriptionPairing {
	return SubscriptionPairing{
		Activate:            true,
		Role:                ServiceRoleClients,
		ServiceShardGroup:   2,
		PeerShardGroup:      2,
		Port:                3210,
		Secret:              ascending(0x00),
		Address:             ascending(0x20),
		PairingToken:        canonicalPairingToken,
		PeerApplicationName: "Inventory",
	}
}

func canonicalAdvertisement() AdvertisementPairing {
	return AdvertisementPairing{
		Activate:            true,
		Role:                ServiceRoleClients,
		ServiceShardGroup:   2,
		PeerShardGroup:      NoShardGroup,
		Port:                3210,
		Secret:              ascending(0x00),
		Address:             ascending(0x20),
		PairingToken:        canonicalPairingToken,
		PeerApplicationName: "Gateway",
	}
}

func appendU16(out []byte, value uint16) []byte {
	return binary.LittleEndian.AppendUint16(out, value)
}

func appendU32(out []byte, value uint32) []byte {
	return binary.LittleEndian.AppendUint32(out, value)
}

func appendU64(out []byte, value uint64) []byte {
	return binary.LittleEndian.AppendUint64(out, value)
}

// specPairingPayload writes the pairing body field by field from the spec,
// apart from the encoder under test.
func specPairingPayload(activate byte, serviceShardGroup uint32, peerShardGroup uint32, name []byte) []byte {
	out := []byte{1, activate, 1, 0}
	out = appendU32(out, serviceShardGroup)
	out = appendU32(out, peerShardGroup)
	out = appendU16(out, 3210)
	secret := ascending(0x00)
	address := ascending(0x20)
	out = append(out, secret[:]...)
	out = append(out, address[:]...)
	out = appendU64(out, canonicalPairingToken)
	out = append(out, byte(len(name)))
	return append(out, name...)
}

// specContainerParameters writes PRDPAR03 field by field from the spec.
func specContainerParameters(bundle []byte) []byte {
	out := []byte("PRDPAR03")
	uuid := ascending(0x80)
	out = append(out, uuid[:]...)
	out = appendU32(out, 512)
	out = appendU32(out, 1024)
	out = appendU16(out, 2)
	out = append(out, 1)
	out = appendU32(out, 7)
	out = appendU32(out, 8)
	out = appendU32(out, 3)
	out = appendU32(out, 4)
	out = appendU32(out, 5)
	out = append(out, 9)
	out = append(out, "Inventory"...)
	out = append(out, 0x16)
	out = appendU32(out, 2)
	out = appendU32(out, 4)
	out = appendU32(out, 2)
	out = append(out, 1)
	out = appendU32(out, 2)
	out = appendU16(out, 3210)
	out = append(out, 2)
	out = appendU32(out, 2)
	out = appendU16(out, 3211)
	out = appendU32(out, 1)
	out = append(out, specPairingPayload(1, 2, 2, []byte("Inventory"))[2:]...)
	out = appendU32(out, 1)
	out = append(out, specPairingPayload(1, 2, NoShardGroup, []byte("Gateway"))[2:]...)
	out = append(out, 0xfd, 0x42)
	out = append(out, make([]byte, 14)...)
	out = append(out, 1, 64, 0, 23)
	out = appendU32(out, 3)
	out = appendU64(out, 44)
	out = appendU64(out, 55)
	out = appendU64(out, 66)
	if bundle == nil {
		out = append(out, 0)
	} else {
		out = append(out, 1)
		out = append(out, bundle...)
	}
	out = appendU64(out, canonicalDeploymentID)
	return appendU32(out, 1)
}

func TestServiceRoleValuesMatchTheCppEnum(t *testing.T) {
	roles := []struct {
		role  ServiceRole
		value uint8
	}{
		{ServiceRoleClients, 1},
		{ServiceRoleSiblings, 2},
		{ServiceRoleCousins, 3},
		{ServiceRoleSeeding, 4},
		{ServiceRoleSharding, 5},
	}
	for _, entry := range roles {
		if uint8(entry.role) != entry.value || !entry.role.Valid() || entry.role.Bit() != 1<<entry.value {
			t.Fatalf("role %d", entry.value)
		}
	}
	for _, invalid := range []ServiceRole{0, 6, 255} {
		if invalid.Valid() {
			t.Fatalf("role %d accepted", invalid)
		}
	}
	if NoShardGroup != 0xFFFFFFFF || MaxApplicationNameBytes != 96 {
		t.Fatal("constants")
	}
	for _, name := range []string{"Inventory", "a.b-c_9", strings.Repeat("x", 96)} {
		if !ApplicationNameValid([]byte(name)) {
			t.Fatalf("name %q rejected", name)
		}
	}
	for _, name := range []string{"", strings.Repeat("x", 97), "in ventory", "in/ventory", "a\x80", "9lives", "12345"} {
		if ApplicationNameValid([]byte(name)) {
			t.Fatalf("name %q accepted", name)
		}
	}
}

type pairingRecorder struct {
	DispatchBase
	advertisements []AdvertisementPairing
	subscriptions  []SubscriptionPairing
}

func (recorder *pairingRecorder) AdvertisementPairing(_ *NeuronHub, pairing AdvertisementPairing) {
	recorder.advertisements = append(recorder.advertisements, pairing)
}

func (recorder *pairingRecorder) SubscriptionPairing(_ *NeuronHub, pairing SubscriptionPairing) {
	recorder.subscriptions = append(recorder.subscriptions, pairing)
}

func TestPairingFramesMatchTheSpecAndFixtures(t *testing.T) {
	subscription := canonicalSubscription()
	advertisement := canonicalAdvertisement()
	subscriptionBytes := specPairingPayload(1, 2, 2, []byte("Inventory"))
	advertisementBytes := specPairingPayload(1, 2, NoShardGroup, []byte("Gateway"))
	if len(subscriptionBytes) != PairingFrameFixedBytes+9 || len(advertisementBytes) != PairingFrameFixedBytes+7 {
		t.Fatal("spec pairing sizes")
	}

	for _, entry := range []struct {
		pairing Pairing
		bytes   []byte
		topic   ContainerTopic
		fixture string
	}{
		{subscription, subscriptionBytes, ContainerTopicSubscriptionPairing, "subscription_pairing.activate.bin"},
		{advertisement, advertisementBytes, ContainerTopicAdvertisementPairing, "advertisement_pairing.activate.bin"},
	} {
		encoded, err := EncodePairingPayload(entry.pairing)
		if err != nil || !bytes.Equal(encoded, entry.bytes) {
			t.Fatalf("EncodePairingPayload = %x, %v", encoded, err)
		}
		decoded, err := DecodePairingPayload(entry.bytes)
		if err != nil || decoded != entry.pairing {
			t.Fatalf("DecodePairingPayload = %#v, %v", decoded, err)
		}
		if !bytes.Equal(fixtureBytes(t, "payload."+entry.fixture), entry.bytes) {
			t.Fatalf("payload fixture %s differs from the spec", entry.fixture)
		}
		if !bytes.Equal(fixtureBytes(t, "frame."+entry.fixture), BuildMessageFrame(entry.topic, entry.bytes)) {
			t.Fatalf("frame fixture %s differs from the spec", entry.fixture)
		}
	}

	revoked, err := DecodePairingPayload(specPairingPayload(0, 2, 2, []byte("Inventory")))
	if err != nil || revoked.Activate || revoked.Secret != subscription.Secret {
		t.Fatalf("revocation = %#v, %v", revoked, err)
	}

	recorder := &pairingRecorder{}
	hub, err := NewBorrowedNeuronHubFromParameters(recorder, ContainerParameters{})
	if err != nil {
		t.Fatalf("NewBorrowedNeuronHubFromParameters: %v", err)
	}
	if _, err := hub.HandleFrame(MessageFrame{Topic: ContainerTopicSubscriptionPairing, Payload: subscriptionBytes}); err != nil {
		t.Fatalf("HandleFrame(subscription): %v", err)
	}
	if _, err := hub.HandleFrame(MessageFrame{Topic: ContainerTopicAdvertisementPairing, Payload: advertisementBytes}); err != nil {
		t.Fatalf("HandleFrame(advertisement): %v", err)
	}
	if len(recorder.subscriptions) != 1 || recorder.subscriptions[0] != subscription {
		t.Fatalf("subscriptions = %#v", recorder.subscriptions)
	}
	if len(recorder.advertisements) != 1 || recorder.advertisements[0] != advertisement {
		t.Fatalf("advertisements = %#v", recorder.advertisements)
	}
}

// Every shared malformed fixture must be rejected by the decoder it targets.
func TestMalformedFixturesAreRejected(t *testing.T) {
	var manifest struct {
		Malformed []struct {
			Decoder string
			File    string
			Name    string
			Size    int
		}
	}
	if err := json.Unmarshal(fixtureBytes(t, "manifest.json"), &manifest); err != nil {
		t.Fatalf("prodigy: parse fixture manifest: %v", err)
	}
	if len(manifest.Malformed) == 0 {
		t.Fatal("fixture manifest has no malformed fixtures")
	}

	for _, entry := range manifest.Malformed {
		data := fixtureBytes(t, entry.File)
		if len(data) != entry.Size {
			t.Fatalf("%s: size %d, manifest says %d", entry.Name, len(data), entry.Size)
		}

		var err error
		switch entry.Decoder {
		case "pairingPayload":
			_, err = DecodePairingPayload(data)
		case "containerParameters":
			_, err = DecodeContainerParameters(data)
		case "singleHolderNotice":
			_, err = DecodeSingleHolderNotice(data)
		case "statefulMemberRetiredNotice":
			_, err = DecodeStatefulMemberRetirementPayload(data)
		default:
			t.Fatalf("unknown malformed decoder %s", entry.Decoder)
		}
		if err == nil {
			t.Fatalf("%s was accepted", entry.Name)
		}
	}
}

func TestPairingFramesRejectMalformedBodies(t *testing.T) {
	valid := specPairingPayload(1, 2, 2, []byte("Inventory"))
	mutated := func(offset int, value byte) []byte {
		out := append([]byte(nil), valid...)
		out[offset] = value
		return out
	}

	var rejects [][]byte
	// Every truncation, and a trailing byte.
	for length := 0; length < len(valid); length += 1 {
		rejects = append(rejects, append([]byte(nil), valid[:length]...))
	}
	rejects = append(rejects, append(append([]byte(nil), valid...), 'x'))
	// version 0 and 2, activate 2, role 0/6/255, reserved 1.
	rejects = append(rejects, mutated(0, 0), mutated(0, 2), mutated(1, 2))
	rejects = append(rejects, mutated(2, 0), mutated(2, 6), mutated(2, 255), mutated(3, 1))
	// Name length 0, name bytes outside the alphabet, a name length that
	// disagrees with the bytes present, and a 97-byte name.
	rejects = append(rejects,
		specPairingPayload(1, 2, 2, nil),
		specPairingPayload(1, 2, 2, []byte("Inven tory")),
		specPairingPayload(1, 2, 2, []byte("Inven/tory")),
		specPairingPayload(1, 2, 2, []byte{'I', 0xC3, 0xA9}),
		mutated(54, 10),
		mutated(54, 8),
		specPairingPayload(1, 2, 2, bytes.Repeat([]byte{'x'}, 97)))
	if _, err := DecodePairingPayload(specPairingPayload(1, 2, 2, bytes.Repeat([]byte{'x'}, 96))); err != nil {
		t.Fatalf("96-byte name rejected: %v", err)
	}

	recorder := &pairingRecorder{}
	hub, err := NewBorrowedNeuronHubFromParameters(recorder, ContainerParameters{})
	if err != nil {
		t.Fatalf("NewBorrowedNeuronHubFromParameters: %v", err)
	}
	for index, bad := range rejects {
		if _, err := DecodePairingPayload(bad); err == nil {
			t.Fatalf("malformed pairing %d decoded: %x", index, bad)
		}
		for _, topic := range []ContainerTopic{ContainerTopicSubscriptionPairing, ContainerTopicAdvertisementPairing} {
			if _, err := hub.HandleFrame(MessageFrame{Topic: topic, Payload: bad}); err == nil {
				t.Fatalf("malformed pairing %d handled on topic %d", index, topic)
			}
		}
	}
	if len(recorder.subscriptions) != 0 || len(recorder.advertisements) != 0 {
		t.Fatal("malformed pairings reached dispatch")
	}

	unnamed := canonicalSubscription()
	unnamed.PeerApplicationName = ""
	if _, err := EncodePairingPayload(unnamed); err == nil {
		t.Fatal("encoded a pairing without a peer name")
	}
	unnamed.PeerApplicationName = "a b"
	if _, err := EncodePairingPayload(unnamed); err == nil {
		t.Fatal("encoded a pairing with an invalid peer name")
	}
	unnamed.PeerApplicationName = "Inventory"
	unnamed.Role = 0
	if _, err := EncodePairingPayload(unnamed); err == nil {
		t.Fatal("encoded a pairing with role 0")
	}
}

func TestCompactStartupMagic(t *testing.T) {
	if SDKVersion != "1.0.0" || WireSeries != "WIRE_V2" || WireProtocolVersion != 5 {
		t.Fatal("unexpected startup version")
	}
	spec := specContainerParameters(nil)
	params, err := DecodeContainerParameters(spec)
	if err != nil || params.ApplicationName != "Inventory" || params.TaskAttemptNumber != 1 {
		t.Fatalf("PRDPAR03 decode: %v", err)
	}
	for _, magic := range []string{"PRDPAR01", "PRDPAR02", "PRDPBF02", "PRDPBF03"} {
		copy(spec, magic)
		if _, err := DecodeContainerParameters(spec); err == nil {
			t.Fatalf("accepted startup magic %q", magic)
		}
	}
}

func TestFixtureContainerParametersDecode(t *testing.T) {
	spec := specContainerParameters(fixtureBytes(t, "startup.credential_bundle.full.bin")[8:])
	if !bytes.Equal(fixtureBytes(t, "startup.container_parameters.full.bin"), spec) {
		t.Fatal("startup fixture differs from the spec")
	}
	params, err := DecodeContainerParameters(spec)
	if err != nil {
		t.Fatalf("DecodeContainerParameters: %v", err)
	}

	if params.UUID != ascending(0x80) || params.MemoryMB != 512 || params.StorageMB != 1024 || params.LogicalCores != 2 {
		t.Fatalf("unexpected resources: %#v", params)
	}
	if !reflect.DeepEqual(params.IsolatedChildCgroups, []int32{7}) || params.BackgroundChildCgroup != 8 || params.NeuronFD != 3 || params.LowCPU != 4 || params.HighCPU != 5 {
		t.Fatalf("unexpected fds and cpus: %#v", params)
	}
	if params.ApplicationName != "Inventory" || params.OwnRoles != 0x16 || params.ShardGroup != 2 || params.ShardGroups != 4 {
		t.Fatalf("unexpected identity: %#v", params)
	}
	if !params.HoldsRole(ServiceRoleClients) || !params.HoldsRole(ServiceRoleSiblings) || params.HoldsRole(ServiceRoleCousins) ||
		!params.HoldsRole(ServiceRoleSeeding) || params.HoldsRole(ServiceRoleSharding) {
		t.Fatalf("unexpected roles %#x", params.OwnRoles)
	}
	wantServices := []OwnService{{ServiceRoleClients, 2, 3210}, {ServiceRoleSiblings, 2, 3211}}
	if !reflect.DeepEqual(params.OwnServices, wantServices) {
		t.Fatalf("own services = %#v", params.OwnServices)
	}
	if len(params.SubscriptionPairings) != 1 || params.SubscriptionPairings[0] != canonicalSubscription() {
		t.Fatalf("unexpected subscription pairings: %#v", params.SubscriptionPairings)
	}
	if len(params.AdvertisementPairings) != 1 || params.AdvertisementPairings[0] != canonicalAdvertisement() {
		t.Fatalf("unexpected advertisement pairings: %#v", params.AdvertisementPairings)
	}
	if params.Private6.Address[0] != 0xfd || params.Private6.Address[1] != 0x42 || !params.Private6.IsIPv6 || params.Private6.CIDR != 64 {
		t.Fatalf("unexpected private6: %#v", params.Private6)
	}
	if params.JustCrashed || params.DatacenterUniqueTag != 23 || !reflect.DeepEqual(params.Flags, []uint64{44, 55, 66}) {
		t.Fatalf("unexpected tail: %#v", params)
	}
	if params.CredentialBundle == nil || params.CredentialBundle.BundleGeneration != 101 {
		t.Fatalf("unexpected credential bundle: %#v", params.CredentialBundle)
	}
	if len(params.CredentialBundle.TLSResumptionSnapshots) != 1 {
		t.Fatalf("unexpected embedded tls resumption snapshots: %#v", params.CredentialBundle.TLSResumptionSnapshots)
	}
	if params.TaskAttemptNumber != 1 {
		t.Fatalf("attempt = %d", params.TaskAttemptNumber)
	}

	// Offsets into the canonical bytes: the background child cgroup, the name
	// length, own_roles and the first own service's role.
	const backgroundChild = 8 + 16 + 4 + 4 + 2 + 1 + 4
	const nameLength = backgroundChild + 4 + 12
	const ownRoles = nameLength + 1 + 9
	const firstOwnServiceRole = ownRoles + 1 + 4 + 4 + 4
	mutated := func(offset int, value byte) []byte {
		out := append([]byte(nil), spec...)
		out[offset] = value
		return out
	}
	rejects := map[string][]byte{
		"trailing":          append(append([]byte(nil), spec...), 0),
		"short":             spec[:len(spec)-1],
		"no tail":           spec[:len(spec)-12],
		"background fd 2":   mutated(backgroundChild, 2),
		"empty name":        mutated(nameLength, 0),
		"name byte":         mutated(nameLength+1, ' '),
		"own roles bit 0":   mutated(ownRoles, 0x16|0x01),
		"own roles bit 6":   mutated(ownRoles, 0x16|0x40),
		"own roles bit 7":   mutated(ownRoles, 0x16|0x80),
		"own service role0": mutated(firstOwnServiceRole, 0),
		"own service role6": mutated(firstOwnServiceRole, 6),
	}
	for label, bad := range rejects {
		if _, err := DecodeContainerParameters(bad); err == nil {
			t.Fatalf("%s: decode accepted invalid startup parameters", label)
		}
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

func TestStatefulMemberRetired(t *testing.T) {
	payload := fixtureBytes(t, "payload.stateful_member_retired.notice.bin")
	noticeFrame := fixtureBytes(t, "frame.stateful_member_retired.notice.bin")
	ackPayload := fixtureBytes(t, "payload.stateful_member_retired_ack.notice.bin")
	ackFrame := fixtureBytes(t, "frame.stateful_member_retired_ack.notice.bin")

	retirement, err := DecodeStatefulMemberRetirementPayload(payload)
	if err != nil {
		t.Fatalf("DecodeStatefulMemberRetirementPayload: %v", err)
	}
	// version 2, sequence 9, container, address, shard group 2, replacement
	// container, replacement address; the ack echoes sequence and container.
	spec := []byte{2}
	spec = appendU64(spec, 9)
	for _, first := range []byte{0x40, 0x50} {
		value := ascending(first)
		spec = append(spec, value[:]...)
	}
	spec = appendU32(spec, 2)
	for _, first := range []byte{0x60, 0x70} {
		value := ascending(first)
		spec = append(spec, value[:]...)
	}
	if len(spec) != 77 || !bytes.Equal(payload, spec) {
		t.Fatalf("retirement fixture differs from the spec: %x", payload)
	}
	specAck := appendU64([]byte{1}, 9)
	container := ascending(0x40)
	specAck = append(specAck, container[:]...)
	if !bytes.Equal(ackPayload, specAck) {
		t.Fatalf("retirement ack fixture differs from the spec: %x", ackPayload)
	}
	want := StatefulMemberRetirement{
		Sequence:                 9,
		ContainerUUID:            ascending(0x40),
		Address:                  ascending(0x50),
		ShardGroup:               2,
		ReplacementContainerUUID: ascending(0x60),
		ReplacementAddress:       ascending(0x70),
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
	wrongVersion := mutated(0, []byte{1})
	// The 87-byte version 1 shape: sequence, application, deployment, then
	// the rest of the notice.
	version1 := appendU64([]byte{1}, 9)
	version1 = appendU16(version1, 0x1234)
	version1 = appendU64(version1, 0x1234000000000009)
	version1 = append(version1, payload[9:]...)
	rejects := map[string][]byte{
		"short":                       payload[:len(payload)-1],
		"long":                        append(append([]byte(nil), payload...), 0),
		"version 1":                   wrongVersion,
		"version 3":                   mutated(0, []byte{3}),
		"version 1 shape":             version1,
		"zero sequence":               mutated(1, make([]byte, 8)),
		"max sequence":                mutated(1, bytes.Repeat([]byte{0xff}, 8)),
		"zero container":              mutated(9, make([]byte, 16)),
		"replacement equals retired":  mutated(45, payload[9:25]),
		"address without replacement": mutated(45, make([]byte, 16)),
	}
	for label, bad := range rejects {
		if _, err := DecodeStatefulMemberRetirementPayload(bad); err == nil {
			t.Fatalf("%s: decode accepted invalid notice", label)
		}
	}
	noReplacement, err := DecodeStatefulMemberRetirementPayload(mutated(45, make([]byte, 32)))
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
	role       ServiceRole
	shardGroup uint32
	generation uint64
	isHolder   bool
}

type singleHolderRecorder struct {
	DispatchBase
	events []singleHolderEvent
}

func (recorder *singleHolderRecorder) SingleHolder(_ *NeuronHub, role ServiceRole, shardGroup uint32, generation uint64, isHolder bool) {
	recorder.events = append(recorder.events, singleHolderEvent{role, shardGroup, generation, isHolder})
}

func TestFixtureSingleHolder(t *testing.T) {
	// version 2, role clients, holder, reserved, shard group 2, generation 7.
	payload := []byte{2, 1, 1, 0, 2, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0}
	frameBytes := fixtureBytes(t, "frame.single_holder.holder.bin")
	if !bytes.Equal(fixtureBytes(t, "payload.single_holder.holder.bin"), payload) {
		t.Fatal("single holder fixture differs from the spec")
	}

	notice, err := DecodeSingleHolderNotice(payload)
	if err != nil {
		t.Fatalf("DecodeSingleHolderNotice: %v", err)
	}
	if notice != (SingleHolderNotice{Role: ServiceRoleClients, ShardGroup: 2, Generation: 7, IsHolder: true}) {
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

	recorder := &singleHolderRecorder{}
	hub, err := NewBorrowedNeuronHubFromParameters(recorder, ContainerParameters{})
	if err != nil {
		t.Fatalf("NewBorrowedNeuronHubFromParameters: %v", err)
	}
	if state := hub.SingleHolderState(ServiceRoleClients, 2); state != (SingleHolderState{}) {
		t.Fatalf("state before any notice = %#v", state)
	}

	if outbound, err := hub.HandleFrame(frame); err != nil || len(outbound) != 0 {
		t.Fatalf("HandleFrame = %#v, %v", outbound, err)
	}
	want := []singleHolderEvent{{ServiceRoleClients, 2, 7, true}}
	if !reflect.DeepEqual(recorder.events, want) {
		t.Fatalf("events = %#v, want %#v", recorder.events, want)
	}
	held := SingleHolderState{Known: true, Generation: 7, IsHolder: true}
	if state := hub.SingleHolderState(ServiceRoleClients, 2); state != held {
		t.Fatalf("clients group 2 state = %#v, want %#v", state, held)
	}
	if state := hub.SingleHolderState(ServiceRoleClients, 3); state != (SingleHolderState{}) {
		t.Fatalf("clients group 3 state = %#v", state)
	}
	if state := hub.SingleHolderState(ServiceRoleSiblings, 2); state != (SingleHolderState{}) {
		t.Fatalf("siblings group 2 state = %#v", state)
	}

	// Wrong size (15, 17, the 18-byte version 1 shape), version 1 and 3, role
	// 0/6, is_holder 2, reserved 1, generation 0.
	withByte := func(index int, value byte) []byte {
		bad := append([]byte(nil), payload...)
		bad[index] = value
		return bad
	}
	version1 := []byte{1}
	version1 = appendU64(version1, 0x0102010000000001)
	version1 = appendU64(version1, 7)
	version1 = append(version1, 1)
	zeroGeneration := append([]byte(nil), payload...)
	copy(zeroGeneration[8:16], make([]byte, 8))
	rejected := [][]byte{
		append([]byte(nil), payload[:15]...),
		append(append([]byte(nil), payload...), 0),
		version1,
		withByte(0, 1),
		withByte(0, 3),
		withByte(1, 0),
		withByte(1, 6),
		withByte(2, 2),
		withByte(3, 1),
		zeroGeneration,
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
	if state := hub.SingleHolderState(ServiceRoleClients, 2); state != held {
		t.Fatalf("malformed notices changed state: %#v", state)
	}

	// Latest wins: the ex-holder learns it lost the role.
	lost := append([]byte(nil), payload...)
	lost[8] = 8
	lost[2] = 0
	if _, err := hub.HandleFrame(MessageFrame{Topic: ContainerTopicSingleHolder, Payload: lost}); err != nil {
		t.Fatalf("lost notice: %v", err)
	}
	lostState := SingleHolderState{Known: true, Generation: 8, IsHolder: false}
	if state := hub.SingleHolderState(ServiceRoleClients, 2); state != lostState {
		t.Fatalf("clients group 2 state = %#v, want %#v", state, lostState)
	}

	// Another shard group is tracked on its own.
	lost[4] = 3
	if _, err := hub.HandleFrame(MessageFrame{Topic: ContainerTopicSingleHolder, Payload: lost}); err != nil {
		t.Fatalf("group 3 notice: %v", err)
	}
	if len(recorder.events) != 3 || recorder.events[2] != (singleHolderEvent{ServiceRoleClients, 3, 8, false}) {
		t.Fatalf("group 3 notice events = %#v", recorder.events)
	}
	if state := hub.SingleHolderState(ServiceRoleClients, 3); state != lostState {
		t.Fatalf("clients group 3 state = %#v", state)
	}

	// A Dispatch without the optional SingleHolder method still tracks state.
	plain, err := NewBorrowedNeuronHubFromParameters(plainDispatch{}, ContainerParameters{})
	if err != nil {
		t.Fatalf("NewBorrowedNeuronHubFromParameters: %v", err)
	}
	if _, err := plain.HandleFrame(frame); err != nil {
		t.Fatalf("plain HandleFrame: %v", err)
	}
	if state := plain.SingleHolderState(ServiceRoleClients, 2); state != held {
		t.Fatalf("plain state = %#v", state)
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
