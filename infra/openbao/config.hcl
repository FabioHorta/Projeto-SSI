ui = false
disable_mlock = true
api_addr = "https://openbao:8200"
cluster_addr = "https://openbao:8201"

storage "raft" {
  path = "/openbao/data"
  node_id = "local-kms-1"
}

listener "tcp" {
  address = "0.0.0.0:8200"
  tls_disable = false
  tls_min_version = "tls12"
  tls_cert_file = "/openbao/tls/server.pem"
  tls_key_file = "/openbao/tls/server.key"
}
