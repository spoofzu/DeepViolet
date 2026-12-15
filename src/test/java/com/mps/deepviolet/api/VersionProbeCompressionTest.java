package com.mps.deepviolet.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URL;
import java.util.Set;

import org.junit.jupiter.api.Test;

/**
 * CRIME detection in the version probe of
 * {@link CipherSuiteUtil#getServerMetadataInstance}, run against a loopback
 * {@link FakeTlsServer}. No network access.
 */
class VersionProbeCompressionTest {

	private static final int TLS_1_1 = 0x0302;
	private static final int TLS_1_2 = 0x0303;
	private static final int RSA_AES128_SHA = 0x002f;

	/**
	 * Server compresses on TLS 1.1 but not TLS 1.2. Answers the version probe
	 * (which offers Deflate) per version, and answers enumeration only while
	 * 0x002f is still offered, so each sweep ends after a few connections.
	 */
	private static FakeTlsServer.Reply compressOnTls11(FakeTlsServer.Hello h) {
		if (!h.cipherSuites().contains(RSA_AES128_SHA)) {
			return null;
		}
		boolean offersDeflate = h.compressionMethods().contains(1);
		int compression = (offersDeflate && h.legacyVersion() == TLS_1_1) ? 1 : 0;
		return new FakeTlsServer.Reply(h.legacyVersion(), RSA_AES128_SHA, compression);
	}

	@Test
	void deflateCompressionIsReportedIfAnyVersionCompresses() throws Exception {
		try (FakeTlsServer server = new FakeTlsServer(VersionProbeCompressionTest::compressOnTls11)) {
			URL target = new URL("https://127.0.0.1:" + server.port() + "/");
			// Dead URL so the session's HTTP-header fetch doesn't reach the fake server.
			MutableSession session = new MutableSession(new URL("https://127.0.0.1:1/"), new IHost[0]);

			CipherSuiteUtil.getServerMetadataInstance(target, ISession.CIPHER_NAME_CONVENTION.IANA,
					session, new BackgroundTask(), Set.of(TLS_1_1, TLS_1_2));

			assertEquals("true",
					session.getSessionPropertyValue(ISession.SESSION_PROPERTIES.DEFLATE_COMPRESSION));
		}
	}

	@Test
	void deflateCompressionIsFalseWhenNoVersionCompresses() throws Exception {
		try (FakeTlsServer server = new FakeTlsServer(h -> h.cipherSuites().contains(RSA_AES128_SHA)
				? new FakeTlsServer.Reply(h.legacyVersion(), RSA_AES128_SHA, 0) : null)) {
			URL target = new URL("https://127.0.0.1:" + server.port() + "/");
			MutableSession session = new MutableSession(new URL("https://127.0.0.1:1/"), new IHost[0]);

			CipherSuiteUtil.getServerMetadataInstance(target, ISession.CIPHER_NAME_CONVENTION.IANA,
					session, new BackgroundTask(), Set.of(TLS_1_1, TLS_1_2));

			assertEquals("false",
					session.getSessionPropertyValue(ISession.SESSION_PROPERTIES.DEFLATE_COMPRESSION));
		}
	}

	@Test
	void versionIsDetectedWhenServerRefusesDeflateOffers() throws Exception {
		// Like google.com's ECDSA policy on a host with no RSA fallback:
		// any hello that offers Deflate gets refused.
		int ecdsaAes128Gcm = 0xc02b;
		try (FakeTlsServer server = new FakeTlsServer(h ->
				!h.compressionMethods().contains(1) && h.cipherSuites().contains(ecdsaAes128Gcm)
					? new FakeTlsServer.Reply(h.legacyVersion(), ecdsaAes128Gcm, 0) : null)) {
			URL target = new URL("https://127.0.0.1:" + server.port() + "/");
			MutableSession session = new MutableSession(new URL("https://127.0.0.1:1/"), new IHost[0]);

			ServerMetadata md = CipherSuiteUtil.getServerMetadataInstance(target,
					ISession.CIPHER_NAME_CONVENTION.IANA, session, new BackgroundTask(), Set.of(TLS_1_2));

			assertTrue(md.getKeys("getServerMetadataInstance").contains("TLSv1.2"),
					"TLS 1.2 must be detected via a null-compression retry");
			assertEquals("false",
					session.getSessionPropertyValue(ISession.SESSION_PROPERTIES.DEFLATE_COMPRESSION));
		}
	}
}
