package pki

// Enterprise presets: Windows, directory services, databases, VPN,
// network access control and common platform software.
var enterprisePresets = []Preset{
	{"windows-rdp", "Windows Server / client: RDP, WinRM, IIS", "windows-computer", KeyRSA2048, "p12",
		"Names: the computer's FQDN (and short name if users connect with it). Import into the computer store, then bind it to RDP or WinRM.",
		`# PowerShell as administrator on the target computer
$pfx = Import-PfxCertificate -FilePath .\<name>.p12 -CertStoreLocation Cert:\LocalMachine\My -Password (Read-Host -AsSecureString "PKCS#12 password")
# Remote Desktop
$ts = Get-CimInstance -Namespace root\cimv2\TerminalServices -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'"
Set-CimInstance -InputObject $ts -Property @{SSLCertificateSHA1Hash = $pfx.Thumbprint}
# WinRM over HTTPS (optional)
New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $pfx.Thumbprint -Force
# Group Policy alternative: Computer Configuration > Administrative Templates > Windows Components >
#   Remote Desktop Services > Remote Desktop Session Host > Security > "Server authentication certificate template"`},
	{"ad-ldaps", "Active Directory domain controller (LDAPS, Kerberos)", "domain-controller", KeyRSA2048, "p12",
		"Names: the DC's FQDN and the domain name (e.g. dc01.corp.example.com, corp.example.com). Distribute the Iridium root to the domain first (GPO).",
		`# PowerShell as administrator on the domain controller
Import-PfxCertificate -FilePath .\<name>.p12 -CertStoreLocation Cert:\LocalMachine\My -Password (Read-Host -AsSecureString "PKCS#12 password")
# LDAPS picks the certificate up automatically within minutes; to force it:
#   ldp.exe or restart the "Active Directory Domain Services" service
# Test from a client:
Test-NetConnection dc01.corp.example.com -Port 636
# Smart-card / certificate logon: also publish the ISSUING CA to the NTAuth store (Enterprise Admin):
#   certutil -dspublish -f iridium-issuing-ca.cer NTAuthCA`},
	{"user-cert", "User certificate (S/MIME, VPN, 802.1X, mTLS)", "user", KeyRSA2048, "p12",
		"Common name: the person's name. Names: email:user@example.com (S/MIME) and optionally upn:user@corp.example.com (Windows). Hand the .p12 and its password over separately.",
		`Windows: double-click the .p12 > Current User > enter the password > "Automatically select the certificate store"
Outlook:  File > Options > Trust Center > Trust Center Settings > Email Security > Settings > choose the certificate
Thunderbird: Account settings > End-To-End Encryption > S/MIME > Import
macOS/iOS: open the .p12 (Keychain / Settings > Profile)
Note: certificate logon to Active Directory additionally needs a strong mapping (KB5014754),
e.g. altSecurityIdentities "X509:<SKI><subject key identifier>" - see docs/ENTERPRISE.md.`},
	{"mssql", "Microsoft SQL Server (TLS)", "pkcs12-server", KeyRSA2048, "p12",
		"Names: the server FQDN (and the AG listener / instance name the clients use). SQL Server needs RSA.",
		`# Command prompt as administrator on the SQL Server. SQL Server needs the key in a legacy CSP
# with KeySpec AT_KEYEXCHANGE, so import with certutil (asks for the PKCS#12 password):
certutil -csp "Microsoft Enhanced RSA and AES Cryptographic Provider" -importPFX My .\<name>.p12 AT_KEYEXCHANGE
# Windows Server 2016 and older: download the "PKCS#12 legacy" format instead.
# Grant the SQL Server service account read access to the private key:
#   certlm.msc > Personal > Certificates > right-click > All Tasks > Manage Private Keys > add NT Service\MSSQLSERVER (Read)
# SQL Server Configuration Manager > SQL Server Network Configuration > Protocols for MSSQLSERVER >
#   Properties > Certificate: select the certificate; Flags: Force Encryption = Yes; restart the service.
# Clients: Encrypt=True;TrustServerCertificate=False (the Iridium root must be trusted)`},
	{"postgresql-server", "PostgreSQL server", "tls-server", KeyECP256, "pem-zip", "Names: the server FQDN. Clients use sslmode=verify-full with the Iridium root.",
		`# postgresql.conf
ssl = on
ssl_cert_file = '/etc/postgresql/tls/fullchain.pem'
ssl_key_file  = '/etc/postgresql/tls/privkey.pem'   # chown postgres, chmod 600
ssl_ca_file   = '/etc/postgresql/tls/ca-bundle.pem'  # for client certificates
ssl_min_protocol_version = 'TLSv1.2'
# pg_hba.conf: require client certificates for a role
hostssl  all  app  10.0.0.0/8  cert
# client: psql "host=db.example.internal dbname=app user=app sslmode=verify-full sslrootcert=ca-bundle.pem"`},
	{"postgresql-client", "PostgreSQL client certificate", "tls-client", KeyECP256, "pem-zip", "Common name = database role name (pg_hba.conf method cert).",
		`psql "host=db.example.internal dbname=app user=app sslmode=verify-full sslrootcert=ca-bundle.pem sslcert=cert.pem sslkey=privkey.pem"`},
	{"openvpn", "OpenVPN server", "vpn-gateway", KeyECP256, "pem-zip", "Clients use the 'User certificate' or 'TLS client' profile; set remote-cert-tls server on clients.",
		`# server.conf
ca   /etc/openvpn/server/ca-bundle.pem
cert /etc/openvpn/server/cert.pem
key  /etc/openvpn/server/privkey.pem
dh   none
crl-verify /etc/openvpn/server/iridium.crl   # refresh from the repository with a timer
remote-cert-tls client
# client.conf: remote-cert-tls server, verify-x509-name vpn.example.internal name`},
	{"strongswan", "IPsec / IKEv2 gateway (strongSwan, Windows, iOS)", "vpn-gateway", KeyECP256, "pem-zip", "Names: the gateway's DNS name (and IP if clients connect by IP). The certificate includes the IKE intermediate EKU.",
		`# swanctl: /etc/swanctl/x509/cert.pem, /etc/swanctl/private/privkey.pem, /etc/swanctl/x509ca/ca-bundle.pem
connections {
  rw {
    local { auth = pubkey  certs = cert.pem  id = vpn.example.internal }
    remote { auth = pubkey }   # or eap-tls for user certificates
    children { net { local_ts = 10.0.0.0/8 } }
  }
}`},
	{"radius-eap-tls", "RADIUS server for 802.1X / WPA2-Enterprise (EAP-TLS)", "tls-server-client", KeyRSA2048, "pem-zip",
		"Names: the RADIUS server's DNS name; Windows supplicants check it. Users and machines get 'User certificate' / 'Windows computer' certificates.",
		`# FreeRADIUS: mods-available/eap
tls-config tls-common {
  private_key_file = ${certdir}/privkey.pem
  certificate_file = ${certdir}/fullchain.pem
  ca_file          = ${cadir}/ca-bundle.pem
  check_crl        = yes   # CRL from the Iridium repository
}
# Clients (Windows, Android, macOS): validate the server certificate against the Iridium root and the server name.`},
	{"kubernetes-ingress", "Kubernetes ingress (cert-manager)", "acme-default", KeyECP256, "pem-zip", "Prefer ACME with cert-manager (see docs/ENTERPRISE.md). For a one-off TLS secret:",
		`kubectl create secret tls app-tls --cert=fullchain.pem --key=privkey.pem -n app
# Ingress: spec.tls[].secretName = app-tls`},
	{"haproxy", "HAProxy / load balancer", "tls-server", KeyECP256, "pem-zip", "HAProxy expects certificate, chain and key in one file: use <name>-combined.pem (appliance preset) or concatenate fullchain.pem and privkey.pem.",
		`cat fullchain.pem privkey.pem > /etc/haproxy/certs/app.pem
# haproxy.cfg
frontend https
  bind :443 ssl crt /etc/haproxy/certs/ alpn h2,http/1.1`},
	{"keycloak", "Keycloak / identity provider", "tls-server", KeyECP256, "pem-zip", "Keycloak 17+ (Quarkus) reads PEM directly.",
		`# keycloak.conf
https-certificate-file=/opt/keycloak/conf/fullchain.pem
https-certificate-key-file=/opt/keycloak/conf/privkey.pem
hostname=sso.example.internal`},
	{"kafka", "Kafka / Java application (PKCS#12 keystore)", "tls-server-client", KeyRSA2048, "p12", "Java 9+ reads PKCS#12 keystores directly; use the same .p12 as keystore and the root as truststore.",
		`# server.properties
ssl.keystore.type=PKCS12
ssl.keystore.location=/etc/kafka/tls/<name>.p12
ssl.keystore.password=<PKCS#12 password>
ssl.truststore.type=PEM
ssl.truststore.location=/etc/kafka/tls/ca-bundle.pem
ssl.client.auth=required`},
	{"elastic", "Elasticsearch / OpenSearch node", "tls-server-client", KeyECP256, "pem-zip", "Nodes need server and client authentication for transport TLS.",
		`# elasticsearch.yml
xpack.security.transport.ssl.enabled: true
xpack.security.transport.ssl.key: tls/privkey.pem
xpack.security.transport.ssl.certificate: tls/fullchain.pem
xpack.security.transport.ssl.certificate_authorities: ["tls/ca-bundle.pem"]
xpack.security.http.ssl.enabled: true
xpack.security.http.ssl.key: tls/privkey.pem
xpack.security.http.ssl.certificate: tls/fullchain.pem`},
}

func init() { Presets = append(Presets, enterprisePresets...) }
