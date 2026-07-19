module github.com/0TrustCloud/social

go 1.25.10

require (
	github.com/0TrustCloud/moderation v0.0.0
	github.com/0TrustCloud/orchid_log v0.0.0
	github.com/0TrustCloud/product_security v0.0.0
	github.com/0TrustCloud/searchindex v0.0.0
	github.com/0TrustCloud/secure_data_format v0.0.0
	github.com/0TrustCloud/ultimate_db v1.3.5
	github.com/0TrustCloud/ultimate_keystore v0.0.0
)

require (
	github.com/0TrustCloud/guikit v1.1.3 // indirect
	github.com/golang-jwt/jwt/v5 v5.3.1 // indirect
	github.com/gorilla/websocket v1.5.3 // indirect
)

replace (
	github.com/0TrustCloud/moderation => ../modules/moderation
	github.com/0TrustCloud/orchid_log => ../modules/orchid_log
	github.com/0TrustCloud/product_security => ../modules/product_security
	github.com/0TrustCloud/searchindex => ../modules/searchindex
	github.com/0TrustCloud/secure_data_format => ../modules/secure_data_format
	github.com/0TrustCloud/ultimate_db => ../modules/ultimate_db
	github.com/0TrustCloud/ultimate_keystore => ../modules/ultimate_keystore
)
