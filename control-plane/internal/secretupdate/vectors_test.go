package secretupdate

// Fixed vectors for the inputs in secretupdate_test.go. The Rust mirror
// (provider-agent agent-core, secret_update.rs) asserts the same values.
const (
	vectorSecretIDHex = "47facce23a4e378e2db6678d49886c2c01fb69ec0fba65258571f9c19c06eb7f"
	vectorDigestHex   = "0dc41e9a802c44e72e784460ac8c5ed986a023af4987724b2b02b50111e0ccf5"
	vectorInfoHex     = "6f70656e696e6672612d7365637265742d7570646174652d7631001111111111111111111111111111111111111111111111111111111111111111070000000000000047facce23a4e378e2db6678d49886c2c01fb69ec0fba65258571f9c19c06eb7f0300000000000000"
)
