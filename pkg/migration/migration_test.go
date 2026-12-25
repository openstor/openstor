package migration

import (
	"bytes"
	"context"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	"github.com/openstor/openstor/internal/storage/xlmeta"
	"github.com/openstor/openstor/pkg/auth"
	iampolicy "github.com/openstor/openstor/pkg/iam/policy"
)

func TestTargetContractDescribe(t *testing.T) {
	info := Describe()
	if info.TargetFormatVersion != TargetFormatVersion || info.OSXLMajor != 1 || info.OSXLMinor != 0 {
		t.Fatalf("unexpected contract %+v", info)
	}
	if err := ValidateContractVersion(TargetFormatVersion); err != nil {
		t.Fatal(err)
	}
	if err := ValidateContractVersion(TargetFormatVersion + 1); err == nil {
		t.Fatal("expected contract version mismatch")
	}
}

func TestFormatRoundTripAndStrictDecode(t *testing.T) {
	f := FormatErasureV3{
		Version: "1",
		Format:  "xl",
		ID:      "592a41c2-b7cc-4130-b883-c4b5cb15965b",
		XL: FormatErasureXL{
			Version: "3",
			This:    "da017d62-70e3-45f1-8a1a-587707e69ad1",
			Sets: [][]string{{
				"e07285a6-8c73-4962-89c6-047fb939f803",
				"33b8d431-482d-4376-b63c-626d229f0a29",
				"cff6513a-4439-4dc1-bcaa-56c9e880c352",
				"da017d62-70e3-45f1-8a1a-587707e69ad1",
			}},
			DistributionAlgo: "SIPMOD+PARITY",
		},
	}
	data, err := EncodeFormatJSON(f)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeFormatJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != f.ID || got.XL.This != f.XL.This {
		t.Fatalf("roundtrip mismatch: %+v", got)
	}
	if _, err := DecodeFormatJSON(append(data, []byte(`{"extra":1}`)...)); err == nil {
		t.Fatal("expected trailing JSON rejection")
	}
	if _, err := DecodeFormatJSON([]byte(`{"version":"1","format":"xl","id":"592a41c2-b7cc-4130-b883-c4b5cb15965b","xl":{"version":"3","this":"da017d62-70e3-45f1-8a1a-587707e69ad1","sets":[["da017d62-70e3-45f1-8a1a-587707e69ad1"]],"distributionAlgo":"SIPMOD+PARITY"},"unknown":true}`)); err == nil {
		t.Fatal("expected unknown field rejection")
	}
}

func TestBucketMetadataRoundTripAndStrictDecode(t *testing.T) {
	in := BucketMetadataInput{
		Name:                  "bucket",
		Created:               time.Unix(1700000000, 0).UTC(),
		LockEnabled:           false,
		PolicyConfigJSON:      []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":["*"]},"Action":["s3:GetObject"],"Resource":["arn:aws:s3:::bucket/*"]}]}`),
		NotificationConfigXML: []byte(`<NotificationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><QueueConfiguration><Id>1</Id><Queue>arn:openstor:sqs::1:webhook</Queue><Event>s3:ObjectCreated:*</Event></QueueConfiguration></NotificationConfiguration>`),
		LifecycleConfigXML:    []byte(`<LifecycleConfiguration><Rule><ID>expire</ID><Status>Enabled</Status><Filter><Prefix>logs/</Prefix></Filter><Expiration><Days>7</Days></Expiration></Rule></LifecycleConfiguration>`),
		ObjectLockConfigXML:   bucket.EnabledBucketObjectLockConfig(),
		VersioningConfigXML:   bucket.EnabledBucketVersioningConfig(),
		EncryptionConfigXML:   []byte(`<ServerSideEncryptionConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`),
		TaggingConfigXML:      []byte(`<Tagging><TagSet><Tag><Key>env</Key><Value>test</Value></Tag></TagSet></Tagging>`),
		QuotaConfigJSON:       []byte(`{"quota":1024,"quotatype":"hard"}`),
	}
	data, err := EncodeBucketMetadata(in)
	if err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint16(data[0:2]) != 1 || binary.LittleEndian.Uint16(data[2:4]) != 1 {
		t.Fatal("unexpected bucket metadata header")
	}
	got, err := DecodeBucketMetadata(data)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != in.Name || !bytes.Equal(got.PolicyConfigJSON, in.PolicyConfigJSON) || !bytes.Equal(got.LifecycleConfigXML, in.LifecycleConfigXML) {
		t.Fatalf("bucket metadata mismatch: %+v", got)
	}
	var bm bucket.BucketMetadata
	rest, err := bm.UnmarshalMsg(data[4:])
	if err != nil || len(rest) != 0 {
		t.Fatalf("target UnmarshalMsg: %v rest=%d", err, len(rest))
	}
	// Decode helper rejects unknown messagepack fields.
	bad := append([]byte(nil), data...)
	// Replace the first map key "Name" with an unknown same-length key.
	if !bytes.Contains(bad, []byte("Name")) {
		t.Fatal("fixture does not contain Name key")
	}
	bad = bytes.Replace(bad, []byte("Name"), []byte("Nope"), 1)
	if _, err := DecodeBucketMetadata(bad); err == nil {
		t.Fatal("expected unknown bucket metadata field rejection")
	}
}

func TestIAMCodecsStrictAndRoundTrip(t *testing.T) {
	user := IAMUserIdentityV1{
		Version: 1,
		Credentials: auth.Credentials{
			AccessKey: "testuser", SecretKey: "testsecret", Status: auth.AccountOn,
		},
	}
	data, err := EncodeIAMUserIdentity(user)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeIAMUserIdentity(data)
	if err != nil || got.Credentials.AccessKey != user.Credentials.AccessKey {
		t.Fatalf("decode identity: %+v %v", got, err)
	}
	if _, err := DecodeIAMUserIdentity([]byte(`{"version":1,"credentials":{"accessKey":"a","secretKey":"b"},"unknown":1}`)); err == nil {
		t.Fatal("expected unknown identity field rejection")
	}
	groupData, err := EncodeIAMGroup(IAMGroupV1{Version: 1, Status: "enabled", Members: []string{"a", "b"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeIAMGroup(groupData); err != nil {
		t.Fatal(err)
	}
	if _, err := EncodeIAMGroup(IAMGroupV1{Version: 1, Status: "enabled", Members: []string{"a", "a"}}); err == nil {
		t.Fatal("expected duplicate group member rejection")
	}
	mapData, err := EncodeIAMMappedPolicy(IAMMappedPolicyV1{Version: 1, Policies: "readonly"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeIAMMappedPolicy(mapData); err != nil {
		t.Fatal(err)
	}
	policyData, err := EncodeIAMPolicy(mustPolicy(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeIAMPolicy(policyData); err != nil {
		t.Fatal(err)
	}
	formatData, err := EncodeIAMFormat(IAMFormatV1{Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeIAMFormat(formatData); err != nil {
		t.Fatal(err)
	}
}

func mustPolicy(t *testing.T) iampolicy.Policy {
	t.Helper()
	p, err := iampolicy.ParseConfig(bytes.NewReader([]byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::bucket/*"]}]}`)))
	if err != nil {
		t.Fatal(err)
	}
	return *p
}

func TestServerConfigStrictAndValidation(t *testing.T) {
	cfg := ServerConfig{
		"region": {"1": {{Key: "name", Value: "us-east-1"}}},
		"api":    {"1": {{Key: "requests_max", Value: "1024"}}},
		"notify_webhook": {"1": {
			{Key: "enable", Value: "off"},
			{Key: "endpoint", Value: ""},
		}},
	}
	data, err := EncodeServerConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeServerConfig(data); err != nil {
		t.Fatal(err)
	}
	if _, err := EncodeServerConfig(ServerConfig{"etcd": {"1": {{Key: "endpoints", Value: "x"}}}}); err == nil {
		t.Fatal("expected unsupported subsystem rejection")
	}
	if _, err := EncodeServerConfig(ServerConfig{"api": {"1": {{Key: "bogus_key", Value: "x"}}}}); err == nil {
		t.Fatal("expected invalid key rejection")
	}
	if _, err := DecodeServerConfig([]byte(`{"api":{"1":[{"key":"requests_max","value":"1","extra":true}]}}`)); err == nil {
		t.Fatal("expected unknown JSON field rejection")
	}
}

func TestEncodeSystemObjectTargetLayout(t *testing.T) {
	const driveCount = 4
	payload := []byte(`{"hello":"world"}`)
	res, err := EncodeSystemObject(SystemObjectRequest{
		Bucket:     types.OpenStorMetaBucket,
		Object:     "config/config.json",
		Data:       payload,
		ModTime:    time.Unix(1700000000, 123).UTC(),
		DriveCount: driveCount,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.DataBlocks != 2 || res.ParityBlocks != 2 {
		t.Fatalf("unexpected geometry %d/%d", res.DataBlocks, res.ParityBlocks)
	}
	if !res.Inline {
		t.Fatal("small system object should be inline")
	}
	if len(res.Files) != driveCount {
		t.Fatalf("files = %d, want %d", len(res.Files), driveCount)
	}
	fiBase := types.NewFileInfo(types.PathJoin(types.OpenStorMetaBucket, "config/config.json"), res.DataBlocks, res.ParityBlocks)
	seenIndexes := make(map[int]bool)
	for _, f := range res.Files {
		if f.DriveIndex < 0 || f.DriveIndex >= driveCount {
			t.Fatalf("bad drive index %d", f.DriveIndex)
		}
		var meta xlmeta.XLMetaV2
		if err := meta.Load(f.Data); err != nil {
			t.Fatalf("drive %d xl.meta load: %v", f.DriveIndex, err)
		}
		fi, err := meta.ToFileInfo(types.OpenStorMetaBucket, "config/config.json", "")
		if err != nil {
			t.Fatalf("drive %d ToFileInfo: %v", f.DriveIndex, err)
		}
		if fi.Size != int64(len(payload)) || !fi.ModTime.Equal(time.Unix(1700000000, 123).UTC()) {
			t.Fatalf("drive %d metadata mismatch: %+v", f.DriveIndex, fi)
		}
		if fi.Erasure.Index != fiBase.Erasure.Distribution[f.DriveIndex] {
			t.Fatalf("drive %d erasure index %d, want %d", f.DriveIndex, fi.Erasure.Index, fiBase.Erasure.Distribution[f.DriveIndex])
		}
		if seenIndexes[fi.Erasure.Index] {
			t.Fatalf("duplicate erasure index %d", fi.Erasure.Index)
		}
		seenIndexes[fi.Erasure.Index] = true
		inline, ok := meta.FindInlineData("null")
		if !ok || len(inline) == 0 {
			t.Fatalf("drive %d inline data missing", f.DriveIndex)
		}
	}
	// A larger payload uses external part files and bitrot-sized shard files.
	large := bytes.Repeat([]byte("a"), 600<<10)
	res, err = EncodeSystemObject(SystemObjectRequest{
		Bucket: types.OpenStorMetaBucket, Object: "buckets/large/.metadata.bin",
		Data: large, ModTime: time.Unix(1700000000, 0).UTC(), DriveCount: driveCount,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Inline {
		t.Fatal("large system object should not be inline")
	}
	partFiles := 0
	for _, f := range res.Files {
		if !strings.HasSuffix(f.RelativePath, "/xl.meta") {
			partFiles++
		}
	}
	if partFiles != driveCount {
		t.Fatalf("part files = %d, want %d", partFiles, driveCount)
	}
	erasure, err := xl.NewErasure(context.Background(), res.DataBlocks, res.ParityBlocks, int64(types.BlockSizeV2))
	if err != nil {
		t.Fatal(err)
	}
	wantShard := xl.BitrotShardFileSize(erasure.ShardFileSize(int64(len(large))), erasure.ShardSize(), types.DefaultBitrotAlgorithm)
	for _, f := range res.Files {
		if strings.HasSuffix(f.RelativePath, "/xl.meta") {
			continue
		}
		if int64(len(f.Data)) != wantShard {
			t.Fatalf("part file length %d, want %d", len(f.Data), wantShard)
		}
	}
}

func TestNotificationXMLValidation(t *testing.T) {
	valid := []byte(`<NotificationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><QueueConfiguration><Id>1</Id><Queue>arn:openstor:sqs::1:webhook</Queue><Event>s3:ObjectCreated:Put</Event></QueueConfiguration></NotificationConfiguration>`)
	if err := ValidateNotificationXML(valid); err != nil {
		t.Fatal(err)
	}
	bad := []byte(`<NotificationConfiguration><QueueConfiguration><Id>1</Id><Queue>arn:minio:sqs::1:webhook</Queue><Event>s3:ObjectCreated:Put</Event></QueueConfiguration></NotificationConfiguration>`)
	if err := ValidateNotificationXML(bad); err == nil {
		t.Fatal("expected non-openstor ARN rejection")
	}
}
