package main

import "testing"

func TestParseVolumeFlags(t *testing.T) {
	const id = "6f0e3f0a-0000-4000-8000-000000000000"
	volumes, err := parseVolumeFlags([]string{id + ":/data"})
	if err != nil || len(volumes) != 1 || volumes[0].VolumeId != id || volumes[0].MountPath != "/data" {
		t.Fatalf("volumes = %v, err = %v", volumes, err)
	}
	for _, value := range []string{"", id, id + ":data", id + ":/data:ro", "data:/data"} {
		if _, err := parseVolumeFlags([]string{value}); err == nil {
			t.Fatalf("%q was accepted", value)
		}
	}
}
