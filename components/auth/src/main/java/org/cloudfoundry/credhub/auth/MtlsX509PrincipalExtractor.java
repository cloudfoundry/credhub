package org.cloudfoundry.credhub.auth;

import java.security.cert.X509Certificate;
import java.util.List;
import java.util.regex.Pattern;

import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.Attribute;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import javax.security.auth.x500.X500Principal;

import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.web.authentication.preauth.x509.X509PrincipalExtractor;

/**
 * Extracts the principal from the OU attributes of the client certificate's Subject DN.
 * Cloud Foundry mTLS certificates carry the app identity as {@code OU=app:<uuid-v4>}.
 * OUs that do not have that format (e.g. {@code organization:} and {@code space:}) are
 * skipped, and the first one that does is returned, reading the RFC 2253 subject from
 * left to right. The returned value is the only identity taken from the certificate:
 * {@link UserContextFactory} builds the ACL actor from it.
 * Throws {@link BadCredentialsException} if no OU matches the {@code app:<uuid-v4>} format.
 */
public class MtlsX509PrincipalExtractor implements X509PrincipalExtractor {

    private static final String OU = "OU";
    private static final Pattern MTLS_ID_PATTERN =
            Pattern.compile("app:[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[a-f0-9]{4}-[a-f0-9]{12}");

    @Override
    public Object extractPrincipal(X509Certificate clientCert) {
        X500Principal principal = clientCert.getSubjectX500Principal();
        String subjectDn = principal.getName(X500Principal.RFC2253);
        boolean foundOu = false;
        try {
            List<Rdn> rdns = new LdapName(subjectDn).getRdns();
            // LdapName indexes RDNs from the right of the RFC 2253 string, so walk backwards.
            for (int i = rdns.size() - 1; i >= 0; i--) {
                Attribute ous = rdns.get(i).toAttributes().get(OU);
                if (ous == null) {
                    continue;
                }
                foundOu = true;
                NamingEnumeration<?> values = ous.getAll();
                while (values.hasMore()) {
                    Object value = values.next();
                    if (value instanceof String && MTLS_ID_PATTERN.matcher((String) value).matches()) {
                        return value;
                    }
                }
            }
        } catch (NamingException ex) {
            throw new BadCredentialsException("Failed to parse client certificate subject DN", ex);
        }
        if (foundOu) {
            throw new BadCredentialsException(
                    "No OU attribute matches expected mTLS identity format in client certificate subject DN: "
                            + subjectDn);
        }
        throw new BadCredentialsException(
                "No OU attribute found in client certificate subject DN: " + subjectDn);
    }
}
