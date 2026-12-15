package com.mps.deepviolet.api;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Byte-level tests for the probe ClientHello built by
 * {@link CipherSuiteUtil#makeClientHello(int, java.util.Collection, String)}.
 * No network access.
 */
class ProbeClientHelloTest {

	/** The parts of a ClientHello handshake message these tests inspect. */
	private record ParsedHello(int legacyVersion, List<Integer> cipherSuites,
			List<Integer> compressionMethods, Map<Integer, byte[]> extensions) {}

	/**
	 * Parse a ClientHello handshake message (type, u24 length, body) and
	 * assert that every length field is consistent and the walk consumes
	 * every byte.
	 */
	private static ParsedHello parse(byte[] hello) {
		ByteBuffer b = ByteBuffer.wrap(hello);
		assertEquals(1, b.get() & 0xFF, "handshake type must be ClientHello");
		int bodyLen = ((b.get() & 0xFF) << 16) | ((b.get() & 0xFF) << 8) | (b.get() & 0xFF);
		assertEquals(hello.length - 4, bodyLen, "handshake length");

		int legacyVersion = b.getShort() & 0xFFFF;
		skip(b, 32);                                        // random
		skip(b, b.get() & 0xFF);                            // session id

		int csLen = b.getShort() & 0xFFFF;
		assertEquals(0, csLen % 2, "cipher list length must be even");
		List<Integer> suites = new ArrayList<>();
		for (int i = 0; i < csLen / 2; i++) {
			suites.add(b.getShort() & 0xFFFF);
		}

		int compLen = b.get() & 0xFF;
		List<Integer> compression = new ArrayList<>();
		for (int i = 0; i < compLen; i++) {
			compression.add(b.get() & 0xFF);
		}

		Map<Integer, byte[]> extensions = new LinkedHashMap<>();
		int extLen = b.getShort() & 0xFFFF;
		assertEquals(b.remaining(), extLen, "extensions length");
		while (b.hasRemaining()) {
			int type = b.getShort() & 0xFFFF;
			byte[] data = new byte[b.getShort() & 0xFFFF];
			b.get(data);
			assertFalse(extensions.containsKey(type), "duplicate extension " + type);
			extensions.put(type, data);
		}
		return new ParsedHello(legacyVersion, suites, compression, extensions);
	}

	/** Advance past {@code n} bytes; the length must be read before calling. */
	private static void skip(ByteBuffer b, int n) {
		b.position(b.position() + n);
	}

	private static ParsedHello hello(int version, java.util.Collection<Integer> suites) {
		return parse(CipherSuiteUtil.makeClientHello(version, suites, "example.com"));
	}

	// ---- #422: TLS_FALLBACK_SCSV must never be offered by probes ----

	@ParameterizedTest
	@ValueSource(ints = {0x0300, 0x0301, 0x0302, 0x0303, 0x0304})
	void fallbackScsvIsNeverOffered(int version) {
		assertEquals(List.of(0x002f, 0xc02f),
				hello(version, List.of(0x002f, 0x5600, 0xc02f)).cipherSuites());
	}

	@Test
	void fallbackScsvIsFilteredFromFullCipherMap() {
		// Other tests may load a custom map; start from the bundled one.
		CipherSuiteUtil.resetCipherMap();
		CipherSuiteUtil.ensureCipherMapInitialized();
		assertTrue(CipherSuiteUtil.CIPHER_SUITES.containsKey(0x5600),
				"precondition: ciphermap.yaml lists TLS_FALLBACK_SCSV");
		List<Integer> sent = hello(0x0303, CipherSuiteUtil.CIPHER_SUITES.keySet()).cipherSuites();
		assertFalse(sent.contains(0x5600));
		assertEquals(CipherSuiteUtil.CIPHER_SUITES.size() - 1, sent.size());
	}

	@Test
	void fallbackScsvAliasAbove0xFFFFIsFiltered() {
		// enc16be keeps the low 16 bits, so 0x15600 would go out as 0x5600.
		assertEquals(List.of(0x002f), hello(0x0303, List.of(0x002f, 0x15600)).cipherSuites());
	}

	@Test
	void renegotiationInfoScsvIsKept() {
		assertEquals(List.of(0x002f, 0x00ff), hello(0x0303, List.of(0x002f, 0x00ff)).cipherSuites());
	}

	// ---- #423: supported_versions only on TLS 1.3 probes ----

	private static final int SUPPORTED_VERSIONS = 0x002b;

	@ParameterizedTest
	@ValueSource(ints = {0x0300, 0x0301, 0x0302, 0x0303})
	void legacyProbesOmitSupportedVersions(int version) {
		ParsedHello h = hello(version, List.of(0x002f));
		assertFalse(h.extensions().containsKey(SUPPORTED_VERSIONS));
		assertEquals(version, h.legacyVersion());
	}

	@Test
	void tls13ProbeKeepsSupportedVersions() {
		ParsedHello h = hello(0x0304, List.of(0x1301));
		assertArrayEquals(new byte[] {0x08, 0x03, 0x04, 0x03, 0x03, 0x03, 0x02, 0x03, 0x01},
				h.extensions().get(SUPPORTED_VERSIONS));
		assertEquals(0x0303, h.legacyVersion());
	}

	// ---- supportedSuites block sweep: every 16-bit ID exactly once ----

	@Test
	void scanBlocksCoverEveryIdExactlyOnce() {
		List<Set<Integer>> blocks = CipherSuiteUtil.cipherScanBlocks(6000);
		assertEquals(11, blocks.size());
		List<Integer> all = blocks.stream().flatMap(Set::stream).toList();
		assertEquals(65536, all.size());
		assertEquals(IntStream.rangeClosed(0, 0xFFFF).boxed().toList(), all);
	}

	@Test
	void scanBlockSizesAreFixedExceptTheLast() {
		List<Set<Integer>> blocks = CipherSuiteUtil.cipherScanBlocks(6000);
		blocks.subList(0, 10).forEach(b -> assertEquals(6000, b.size()));
		assertEquals(65536 - 60000, blocks.get(10).size());
	}

	@Test
	void everyScanBlockEncodesWithoutDuplicates() {
		for (Set<Integer> b : CipherSuiteUtil.cipherScanBlocks(6000)) {
			List<Integer> sent = hello(0x0303, b).cipherSuites();
			assertEquals(sent.size(), new HashSet<>(sent).size());
		}
	}

	// ---- Suite enumeration must not offer deflate (google.com refuses ECDSA) ----

	@ParameterizedTest
	@ValueSource(ints = {0x0300, 0x0301, 0x0302, 0x0303})
	void legacyHelloOffersDeflateByDefault(int version) {
		assertEquals(List.of(1, 0), hello(version, List.of(0x002f)).compressionMethods());
	}

	@ParameterizedTest
	@ValueSource(ints = {0x0300, 0x0301, 0x0302, 0x0303, 0x0304})
	void noDeflateHelloOffersNullCompressionOnly(int version) {
		ParsedHello h = parse(CipherSuiteUtil.makeClientHello(version, List.of(0x002f), "example.com", false));
		assertEquals(List.of(0), h.compressionMethods());
	}

	@Test
	void suiteEnumerationOffersNullCompressionOnly() throws Exception {
		try (FakeTlsServer server = new FakeTlsServer(h -> null)) {
			CipherSuiteUtil.supportedSuites(server.address(), 0x0303, new HashSet<>(), null);
			List<FakeTlsServer.Hello> hellos = server.received();
			assertEquals(11, hellos.size(), "one hello per scan block");
			for (FakeTlsServer.Hello h : hellos) {
				assertEquals(List.of(0), h.compressionMethods());
			}
		}
	}

	@Test
	void suiteEnumerationOffersEveryIdOnceExceptFallbackScsv() throws Exception {
		try (FakeTlsServer server = new FakeTlsServer(h -> null)) {
			CipherSuiteUtil.supportedSuites(server.address(), 0x0303, new HashSet<>(), null);
			List<Integer> offered = server.received().stream()
					.flatMap(h -> h.cipherSuites().stream()).toList();
			List<Integer> expected = IntStream.rangeClosed(0, 0xFFFF)
					.filter(id -> id != CipherSuiteUtil.TLS_FALLBACK_SCSV).boxed().toList();
			assertEquals(expected.size(), offered.size(), "no ID offered twice");
			assertEquals(expected, offered.stream().sorted().toList());
		}
	}
}
