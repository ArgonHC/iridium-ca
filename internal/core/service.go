package core

import (
	"errors"

	"github.com/ArgonHC/iridium-ca/internal/pki"
	"github.com/ArgonHC/iridium-ca/internal/store"
)

// ServiceTLS is Iridium's own TLS certificate for the admin and ACME listeners.
type ServiceTLS struct {
	CertPEM  []byte `json:"cert_pem"` // leaf + chain
	KeyEnc   []byte `json:"key_enc"`  // PKCS#8 under the app key
	CAIssued bool   `json:"ca_issued"`
}

// LoadServiceTLS returns the stored service certificate and key (PEM).
func (c *Core) LoadServiceTLS() (certPEM, keyPEM []byte, caIssued bool, err error) {
	var st ServiceTLS
	var ok bool
	c.DB.View(func(tx *store.Tx) error { ok, _ = tx.Get(tMeta, "service_tls", &st); return nil })
	if !ok {
		return nil, nil, false, ErrNotFound
	}
	der, err := c.OpenAppSecret(st.KeyEnc, "service-tls")
	if err != nil {
		return nil, nil, false, err
	}
	k, err := pki.ParsePrivateKey(der)
	if err != nil {
		return nil, nil, false, err
	}
	keyPEM, err = pki.PEMPrivateKey(k)
	return st.CertPEM, keyPEM, st.CAIssued, err
}

// SaveServiceTLS stores the service certificate.
func (c *Core) SaveServiceTLS(certPEM, keyDER []byte, caIssued bool) error {
	enc, err := c.AppSecret(keyDER, "service-tls")
	if err != nil {
		return err
	}
	return c.DB.Update(func(tx *store.Tx) error {
		return tx.Put(tMeta, "service_tls", ServiceTLS{CertPEM: certPEM, KeyEnc: enc, CAIssued: caIssued})
	})
}

// IssueServiceCert issues Iridium's own TLS certificate from the system
// tenant's first active issuing CA.
func (c *Core) IssueServiceCert(names []string) (*IssueResult, error) {
	cas := c.IssuingCAs(SystemTenantID)
	if len(cas) == 0 {
		return nil, errors.New("no active issuing CA in the system tenant")
	}
	return c.Issue(Actor{Type: "system", Name: "service-tls"}, IssueInput{TenantID: SystemTenantID, CAID: cas[0].ID,
		ProfileID: "builtin:tls-server", Names: names, KeyType: pki.KeyECP256, Days: 90, Source: "service"})
}

// ServiceChain returns PEM of leaf plus intermediates.
func ServiceChain(res *IssueResult) []byte {
	out := pki.PEMCert(res.X509.Raw)
	for _, c := range res.Chain {
		if string(c.RawIssuer) == string(c.RawSubject) {
			continue
		}
		out = append(out, pki.PEMCert(c.Raw)...)
	}
	return out
}
