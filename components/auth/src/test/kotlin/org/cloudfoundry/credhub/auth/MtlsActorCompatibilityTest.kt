package org.cloudfoundry.credhub.auth

import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.DERPrintableString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DLSequence
import org.bouncycastle.asn1.DLSet
import org.bouncycastle.asn1.x500.style.BCStyle
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.springframework.security.authentication.BadCredentialsException
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken
import java.security.cert.X509Certificate
import java.util.Date
import javax.security.auth.x500.X500Principal

/**
 * Pins, for subjects carrying more than one OU, that the OU validated at authentication
 * ([MtlsX509PrincipalExtractor]) is the one that becomes the ACL actor ([UserContext.actor]),
 * and which OU that is for each subject shape.
 *
 * Subjects are DER-encoded by hand (DL encoding, so SET members keep the given order) and fed in
 * through a real [X500Principal], which is the only part of the certificate the extractor reads.
 * The actor is taken from the real [X509AuthenticationProvider] and [UserContextFactory].
 */
class MtlsActorCompatibilityTest {
    private val extractor = MtlsX509PrincipalExtractor()
    private val provider = X509AuthenticationProvider()
    private val userContextFactory = UserContextFactory()

    @Test
    fun singleOu() {
        assertValidatedOuIsTheActor(subject(ou(APP), cn()), APP)
    }

    // Diego instance-identity certs: Go's pkix.Name encodes all OUs as one multi-valued RDN.
    @Test
    fun diegoShape_multiValuedOuRdn() {
        assertValidatedOuIsTheActor(subject(ou(ORG, SPACE, APP), cn()), APP)
        assertValidatedOuIsTheActor(subject(ou(APP, SPACE, ORG), cn()), APP)
    }

    @Test
    fun multiValuedOuRdn_withTwoAppOus() {
        assertValidatedOuIsTheActor(subject(ou(APP, OTHER_APP), cn()), APP)
        assertValidatedOuIsTheActor(subject(ou(OTHER_APP, APP), cn()), APP)
    }

    // With two app OUs in separate RDNs the last-encoded one is the identity.
    @Test
    fun separateOuRdns_withTwoAppOus_lastEncodedOuIsValidatedAndIsTheActor() {
        assertValidatedOuIsTheActor(subject(ou(APP), ou(OTHER_APP), cn()), OTHER_APP)
        assertValidatedOuIsTheActor(subject(ou(OTHER_APP), ou(APP), cn()), APP)
    }

    // OUs that are not app identities are skipped wherever they are encoded.
    @Test
    fun separateOuRdns_withAppOuEncodedFirst_appOuIsTheActor() {
        assertValidatedOuIsTheActor(subject(ou(APP), ou(SPACE), ou(ORG), cn()), APP)
    }

    @Test
    fun separateOuRdns_withAppOuEncodedLast_appOuIsTheActor() {
        assertValidatedOuIsTheActor(subject(ou(ORG), ou(SPACE), ou(APP), cn()), APP)
    }

    @Test
    fun noAppOu_isRejected() {
        assertThrows(BadCredentialsException::class.java) {
            extractor.extractPrincipal(certWithSubject(subject(ou(ORG), ou(SPACE), cn())))
        }
        assertThrows(BadCredentialsException::class.java) {
            extractor.extractPrincipal(certWithSubject(subject(ou(ORG, SPACE), cn())))
        }
    }

    private fun assertValidatedOuIsTheActor(
        principal: X500Principal,
        expectedOu: String,
    ) {
        val cert = certWithSubject(principal)
        val validatedOu = extractor.extractPrincipal(cert)
        assertEquals(expectedOu, validatedOu)

        val authenticated = provider.authenticate(PreAuthenticatedAuthenticationToken(validatedOu, cert))
        assertEquals("mtls-$expectedOu", userContextFactory.createUserContext(authenticated).actor)
    }

    private fun certWithSubject(principal: X500Principal): X509Certificate {
        val cert = mock(X509Certificate::class.java)
        `when`(cert.subjectX500Principal).thenReturn(principal)
        `when`(cert.extendedKeyUsage).thenReturn(listOf(X509AuthenticationProvider.CLIENT_AUTH_EXTENDED_KEY_USAGE))
        `when`(cert.notBefore).thenReturn(Date(0))
        `when`(cert.notAfter).thenReturn(Date(0))
        return cert
    }

    private fun subject(vararg rdns: DLSet): X500Principal {
        val v = ASN1EncodableVector()
        rdns.forEach { v.add(it) }
        return X500Principal(DLSequence(v).getEncoded(ASN1Encoding.DL))
    }

    private fun ou(vararg values: String): DLSet {
        val v = ASN1EncodableVector()
        values.forEach { v.add(DERSequence(arrayOf(BCStyle.OU, DERPrintableString(it)))) }
        return DLSet(v)
    }

    private fun cn(): DLSet = DLSet(DERSequence(arrayOf(BCStyle.CN, DERPrintableString("instance-guid"))))

    companion object {
        private const val APP = "app:12345678-1234-4123-a123-123456789012"
        private const val OTHER_APP = "app:87654321-4321-4321-b321-210987654321"
        private const val SPACE = "space:22222222-2222-4222-a222-222222222222"
        private const val ORG = "organization:33333333-3333-4333-a333-333333333333"
    }
}
