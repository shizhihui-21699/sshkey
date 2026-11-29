require 'test/unit'
require 'sshkey'
require 'digest/sha2'

# Tests for the per-algorithm objects (SSHKey::Algorithm) introduced to keep
# algorithm specific knowledge in one place, plus one samples test per
# algorithm that pins a fixed private key to its public key string, bit length
# and SHA256 fingerprint.
class SSHKeyAlgorithmTest < Test::Unit::TestCase

  # https://github.com/jruby/jruby-openssl/issues/189
  # https://github.com/jruby/jruby-openssl/issues/226
  def ecdsa_supported?
    RUBY_PLATFORM != "java"
  end

  RSA_PRIVATE_KEY = <<-EOF
-----BEGIN RSA PRIVATE KEY-----
MIIEogIBAAKCAQEArfTA/lKVR84IMc9ZzXOCHr8DVtR8hzWuEVHF6KElavRHlk14
g0SZu3m908Ejm/XF3EfNHjX9wN+62IMA0QBxkBMFCuLF+U/oeUs0NoDdAEKxjj4n
6lq6Ss8aLct+anMy7D1jwvOLbcwV54w1d5JDdlZVdZ6AvHm9otwJq6rNpDgdmXY4
HgC2nM9csFpuy0cDpL6fdJx9lcNL2RnkRC4+RMsIB+PxDw0j3vDi04dYLBXMGYjy
eGH+mIFpL3PTPXGXwL2XDYXZ2H4SQX6bOoKmazTXq6QXuEB665njh1GxXldoIMcS
shoJL0hrk3WrTOG22N2CQA+IfHgrXJ+A+QUzKQIBIwKCAQBAnLy2O+5N3s/X/I8R
y9E+nrgY79Z7XRTEmrc5JelTnI+eOggwwbVxhP1dR7zE5kItPz2O4NqYGJXbY9u7
V++qiri65oQMJP6Tc7ROwiYzS/jObtugMFPSpLHzwJyrMho6fTOuz3zuRH0qHiJ8
3o4WAs9I8brJqY+UQxmI56t3gfHcX4nRhueyUvmEdDG+4Mob21wED1GD5ENh9ebX
UiuYkeROqd+lfBUkWoxUXi2fjRMSRt7n3bq59pyZQCwKiShIVaonciV8xAAlNvhI
RBzYvXbQ47YgsTmcW4Srlv0j/Oij2/RaDhkJtaXyPkqw9k4B8oCaX3C2x4sdhcwa
iLU7AoGBANb4Rmz1w4wfZSnu/HlW4G0Us+AWVEX+6zePoOartP5Pe5t3XhHW7vpi
YoB4ecqhz4Y1LoYZL07cSsQZHfntUV4eh/apuo/5slrhDkk0ewJkUh6SKLOFNv6Q
7iJnmtzzRovW1MQPa0NeInsUrZYe4B4iGZmK4yEr9+c7IQCPFQvVAoGBAM8ofVgb
gzDYY2uX1lvU9bGAHqA/qNJHcYZBu5AZr7bkZC1GlSKh93ppczdQhiZmj2FQr09R
Z5GgKIlSWk8MYC+kYq7l5r2O42g3Unp+i1Zc5KCYUWYpyeE/jfl5IFJFQJFVtdB1
JlsFxruQIF/HuTzY6D+zF8GzK/T5ZQwigBgFAoGAGJFnImU663FNY+DMZaOHXOxs
VB/PHfE/dBBqKP2uSPMkEcR/x4ZHMo7mr5i9dj5g3CNVxi7Dk/vrSZx4dFWi5i9f
/u7TfisqU4dvWNLMOsmi/C32BeNWvgHvVGOcq4mEZ8DH2+SBSYcZ4i4/uWKdRUW5
yGek7dkjpWXX4s6GD/sCgYEAiCHr+BIUYe1Ipcotx1FuQXFzNhs0bO0et0/EZgJA
RPx8WERTX+bHMy9aV4yv7VlW6C21CDzPB+zncC7NoakMAgzwZE3vZp+6AqgDAAoD
ywnYEcMuLTFnaCJzPYocjdW8t0bz0iEZNIAjgpHpY4M/Np0q6Af5qyyZOpVCZw9b
fX8CgYEAqFpBwetp78UfwvWyKkfN56cY8EaC7gMkwE4gnXsByrqW0f/Shf5ofpO1
kCMav5GhplRYcF3mUO9xiAPx1FxWj/MjeevkmmugIrcYi5OpGu70KoaBmCmb5uV6
zJLsX4h3i0JFdIOaECZEOXhPA7btQT8Vvznj8cHFeeronqdFWf0=
-----END RSA PRIVATE KEY-----
EOF

  DSA_PRIVATE_KEY = <<-EOF
-----BEGIN DSA PRIVATE KEY-----
MIIBvAIBAAKBgQC8lcuXcFcIC9wsV87L6PAwYefKgK0CwTSD1v3/aabZsu4w+UF8
zsPtdsNP8+JWfOp3KFbrUTH+ODgAXF/aL4UZfpbsQe446ZFV8v6dmWqj23sk0FLX
U5l2tsuJ9OdyXetVXjBvoiz+/r4k/iG/esvWlVGEHwq5eYXgQ1GfXABY3QIVAMVe
c7skmkUrCR6iivgZYYe3PQPZAoGBAKnpdEVATtDGOW9w2evSf5kc1InzdTurcJOH
q9qYdCaa8rlMGaIS6XFWcKqBlpj0Mv2R5ldW90bU/RllGvh1KinTIRVTsf4qtZIV
Xy4vN8IYzDL1493nKndMsxsRh50rI1Snn2tssAix64eJ5VFSGlyOYEKYDMlWzHK6
Jg3tVmc6AoGBAIwTRPAEcroqOzaebiVspFcmsXxDQ4wXQZQdho1ExW6FKS8s7/6p
ItmZYXTvJDwLXgq2/iK1fRRcKk2PJEaSuJR7WeNGsJKfWmQ2UbOhqA3wWLDazIZt
cMKjFzD0hM4E8qgjHjMvKDE6WgT6SFP+tqx3nnh7pJWwsbGjSMQexpyRAhQLhz0l
GzM8qwTcXd06uIZAJdTHIQ==
-----END DSA PRIVATE KEY-----
EOF

  ECDSA_PRIVATE_KEY = <<-EOF
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIByjVCRawGxEd/L/VblGjnJTJeOgk6vGFYnolYWHg+JkoAoGCCqGSM49
AwEHoUQDQgAEQOAmNzXT3XN5DQdHBYCgflosVlHd6MUB1n9n6CCijvVJCQGJAA0p
6+3o91ccyA0zHXuUno2eMzBUDghfNZYnHg==
-----END EC PRIVATE KEY-----
EOF

  # ssh-keygen -t ed25519 -N '' -C 'ed@test'; OpenSSH private key format,
  # which this gem cannot read (see test_ed25519_sample).
  ED25519_PRIVATE_KEY = <<-EOF
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACC/eExCUTZ1iSlleri1RoidwumqGFlu3sgHgZfpn23BvgAAAJDFf4lkxX+J
ZAAAAAtzc2gtZWQyNTUxOQAAACC/eExCUTZ1iSlleri1RoidwumqGFlu3sgHgZfpn23Bvg
AAAEBHcSLtgHDoKV518pLKaPRCimeJ+X/HzydAbk0aFEueZb94TEJRNnWJKWV6uLVGiJ3C
6aoYWW7eyAeBl+mfbcG+AAAAB2VkQHRlc3QBAgMEBQY=
-----END OPENSSH PRIVATE KEY-----
EOF

  # Sample values pinned for each algorithm. ssh-keygen -y / -lf cross-checked.
  SAMPLES = [
    {
      type: "rsa",
      private_key: RSA_PRIVATE_KEY,
      ssh_public_key: "ssh-rsa AAAAB3NzaC1yc2EAAAABIwAAAQEArfTA/lKVR84IMc9ZzXOCHr8DVtR8hzWuEVHF6KElavRHlk14g0SZu3m908Ejm/XF3EfNHjX9wN+62IMA0QBxkBMFCuLF+U/oeUs0NoDdAEKxjj4n6lq6Ss8aLct+anMy7D1jwvOLbcwV54w1d5JDdlZVdZ6AvHm9otwJq6rNpDgdmXY4HgC2nM9csFpuy0cDpL6fdJx9lcNL2RnkRC4+RMsIB+PxDw0j3vDi04dYLBXMGYjyeGH+mIFpL3PTPXGXwL2XDYXZ2H4SQX6bOoKmazTXq6QXuEB665njh1GxXldoIMcSshoJL0hrk3WrTOG22N2CQA+IfHgrXJ+A+QUzKQ==",
      bits: 2048,
      sha256_fingerprint: "js3llFehloxCfsVuDw5xu3NtS9AOAxcXY8WL6vkDIts=",
      der_sha256: "debb297c2f596ed08d1b4f2de90e23fd990c57ef3c2615720fc8fce4f6e652ac",
    },
    {
      type: "dsa",
      private_key: DSA_PRIVATE_KEY,
      ssh_public_key: "ssh-dss AAAAB3NzaC1kc3MAAACBALyVy5dwVwgL3CxXzsvo8DBh58qArQLBNIPW/f9pptmy7jD5QXzOw+12w0/z4lZ86ncoVutRMf44OABcX9ovhRl+luxB7jjpkVXy/p2ZaqPbeyTQUtdTmXa2y4n053Jd61VeMG+iLP7+viT+Ib96y9aVUYQfCrl5heBDUZ9cAFjdAAAAFQDFXnO7JJpFKwkeoor4GWGHtz0D2QAAAIEAqel0RUBO0MY5b3DZ69J/mRzUifN1O6twk4er2ph0JpryuUwZohLpcVZwqoGWmPQy/ZHmV1b3RtT9GWUa+HUqKdMhFVOx/iq1khVfLi83whjMMvXj3ecqd0yzGxGHnSsjVKefa2ywCLHrh4nlUVIaXI5gQpgMyVbMcromDe1WZzoAAACBAIwTRPAEcroqOzaebiVspFcmsXxDQ4wXQZQdho1ExW6FKS8s7/6pItmZYXTvJDwLXgq2/iK1fRRcKk2PJEaSuJR7WeNGsJKfWmQ2UbOhqA3wWLDazIZtcMKjFzD0hM4E8qgjHjMvKDE6WgT6SFP+tqx3nnh7pJWwsbGjSMQexpyR",
      bits: 1024,
      sha256_fingerprint: "mPqEPQlOPGORrTJrU17sPax1jOqeutZja6MOsFIca+8=",
      der_sha256: "124a1b51ec00c057fa32bcb1799571407b94e8d3bd944b433965f9424d44c21f",
    },
    {
      type: "ecdsa",
      private_key: ECDSA_PRIVATE_KEY,
      ssh_public_key: "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEDgJjc1091zeQ0HRwWAoH5aLFZR3ejFAdZ/Z+ggoo71SQkBiQANKevt6PdXHMgNMx17lJ6NnjMwVA4IXzWWJx4=",
      bits: 256,
      sha256_fingerprint: "foUpf1ox3KfG3eKgJxGoSdZFRxHPsBYJgfD+CMYky6Y=",
      der_sha256: "56988d78e3bd169e4e6667b965d812ddb6d4e71da0323cd47d89288fac8f2c01",
    },
    {
      # The gem reads Ed25519 public keys but not Ed25519 private keys (the
      # OpenSSL builds bundled with supported Rubies do not parse the OpenSSH
      # private key format), so this sample pins the public key that ssh-keygen
      # derived from ED25519_PRIVATE_KEY.
      type: "ed25519",
      ssh_public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL94TEJRNnWJKWV6uLVGiJ3C6aoYWW7eyAeBl+mfbcG+",
      bits: 256,
      sha256_fingerprint: "pACbEX5+tsjEDwdxkLSz9DAer2/zMyeAIMScWZBvy9E=",
    },
  ]

  def test_rsa_sample
    assert_sample(SAMPLES.find { |s| s[:type] == "rsa" })
  end

  def test_dsa_sample
    assert_sample(SAMPLES.find { |s| s[:type] == "dsa" })
  end

  def test_ecdsa_sample
    return unless ecdsa_supported?
    assert_sample(SAMPLES.find { |s| s[:type] == "ecdsa" })
  end

  def test_ed25519_sample
    sample = SAMPLES.find { |s| s[:type] == "ed25519" }

    assert SSHKey.valid_ssh_public_key?(sample[:ssh_public_key])
    assert_equal sample[:bits], SSHKey.ssh_public_key_bits(sample[:ssh_public_key])
    assert_equal sample[:sha256_fingerprint], SSHKey.sha256_fingerprint(sample[:ssh_public_key])
  end

  # ed25519 private keys are not supported; loading one must not silently
  # produce a key of a different algorithm.
  def test_ed25519_private_key_is_not_read_as_another_algorithm
    key = begin
      SSHKey.new(ED25519_PRIVATE_KEY)
    rescue StandardError, NotImplementedError
      nil
    end

    # Either the load is rejected, or any accepted object is not silently
    # reported as a different algorithm.
    assert(key.nil? || !%w[rsa dsa ecdsa].include?(key.type))
  end

  # Every SSH type name and key type name must resolve through the lookup
  # table the same way the legacy constants describe it.
  def test_lookup_tables_cover_all_supported_types
    assert_equal %w[rsa dsa ecdsa ed25519].sort, SSHKey::Algorithm::BY_NAME.keys.sort

    SSHKey::SSH_TYPES.each do |ssh_type, name|
      algorithm = SSHKey::Algorithm.for_ssh_type(ssh_type)
      assert_not_nil algorithm, "no algorithm for #{ssh_type}"
      assert_equal name, algorithm.name
      assert_equal algorithm, SSHKey::Algorithm.for_name(name)
    end

    assert_equal SSHKey::SSHFP_TYPES.keys.sort, SSHKey::Algorithm::BY_NAME.keys.sort

    # Unknown names are not routed to an algorithm
    assert_nil SSHKey::Algorithm.for_name("bogus")
    assert_nil SSHKey::Algorithm.for_ssh_type("ssh-bogus")
  end

  # Public key parsing dispatches on the SSH type name, not on the key type.
  def test_public_key_parsing_dispatches_by_ssh_type
    SAMPLES.each do |sample|
      next unless sample[:ssh_public_key]
      algorithm = SSHKey::Algorithm.for_ssh_type(sample[:ssh_public_key].split(" ").first)
      assert_not_nil algorithm
      assert_equal sample[:bits], SSHKey.ssh_public_key_bits(sample[:ssh_public_key])
    end
  end

  # The algorithm objects must agree with the SSHKey entry points they back.
  def test_algorithm_objects_agree_with_sshkey_entry_points
    SAMPLES.each do |sample|
      next unless sample[:private_key]
      next if sample[:type] == "ecdsa" && !ecdsa_supported?

      key = SSHKey.new(sample[:private_key])
      algorithm = SSHKey::Algorithm.for_name(sample[:type])

      assert_equal algorithm.name, key.type
      # ECDSA's SSH type depends on the curve, so the object has no single one
      assert_equal algorithm.typestr, key.typestr unless algorithm.name == "ecdsa"
      assert_equal sample[:ssh_public_key].split(" ").first, key.typestr
      assert_equal sample[:bits], key.bits
      assert_equal sample[:ssh_public_key], key.ssh_public_key
      assert_equal SSHKey.sha256_fingerprint(key.ssh_public_key), key.sha256_fingerprint
    end
  end

  def test_generation_uses_algorithm_default_bits
    assert_equal SSHKey::Algorithm.for_name("rsa").default_bits, SSHKey.generate(:type => "rsa").bits
    assert_equal SSHKey::Algorithm.for_name("dsa").default_bits, SSHKey.generate(:type => "dsa").bits

    if ecdsa_supported?
      assert_equal SSHKey::Algorithm.for_name("ecdsa").default_bits, SSHKey.generate(:type => "ecdsa").bits
    end
  end

  private

  def assert_sample(sample)
    key = SSHKey.new(sample[:private_key])

    assert_equal sample[:type], key.type
    assert_equal sample[:ssh_public_key], key.ssh_public_key
    assert_equal sample[:bits], key.bits
    assert_equal sample[:sha256_fingerprint], key.sha256_fingerprint
    # The pinned fingerprint is also produced from the public key string alone
    assert_equal sample[:sha256_fingerprint], SSHKey.sha256_fingerprint(sample[:ssh_public_key])

    if sample[:der_sha256]
      assert_equal sample[:der_sha256], Digest::SHA256.hexdigest(key.key_object.to_der)
    end
  end
end
