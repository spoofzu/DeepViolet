package com.mps.deepviolet.api;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.function.Function;

/**
 * Minimal loopback "TLS server" for probe tests. It records every
 * ClientHello it receives and answers according to a policy: either a
 * plaintext ServerHello + ServerHelloDone (enough for
 * {@link CipherSuiteUtilServerHello}), or closing the connection, which
 * DeepViolet treats like a handshake failure.
 */
final class FakeTlsServer implements AutoCloseable {

	/** A ClientHello as received. */
	record Hello(int legacyVersion, List<Integer> cipherSuites, List<Integer> compressionMethods) {}

	/** What to send back; {@code null} from the policy means close the connection. */
	record Reply(int version, int cipherSuite, int compression) {}

	private final ServerSocket server;
	private final Function<Hello, Reply> policy;
	private final List<Hello> received = Collections.synchronizedList(new ArrayList<>());
	private final Thread acceptor;

	FakeTlsServer(Function<Hello, Reply> policy) throws IOException {
		this.policy = policy;
		this.server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
		this.acceptor = new Thread(this::acceptLoop, "fake-tls-server");
		this.acceptor.setDaemon(true);
		this.acceptor.start();
	}

	InetSocketAddress address() {
		return new InetSocketAddress(InetAddress.getLoopbackAddress(), server.getLocalPort());
	}

	int port() {
		return server.getLocalPort();
	}

	/** Snapshot of every ClientHello received so far, in arrival order. */
	List<Hello> received() {
		synchronized (received) {
			return List.copyOf(received);
		}
	}

	private void acceptLoop() {
		while (!server.isClosed()) {
			try (Socket s = server.accept()) {
				s.setSoTimeout(5000);
				Hello hello = readHello(new DataInputStream(s.getInputStream()));
				if (hello == null) {
					continue;
				}
				received.add(hello);
				Reply reply = policy.apply(hello);
				if (reply != null) {
					writeReply(s.getOutputStream(), reply);
				}
			} catch (IOException e) {
				// closed or client went away; keep serving
			}
		}
	}

	/** Reassemble one handshake message from TLS records and parse it. */
	private static Hello readHello(DataInputStream in) throws IOException {
		ByteArrayOutputStream hs = new ByteArrayOutputStream();
		int needed = -1;
		while (needed < 0 || hs.size() < needed) {
			int type = in.readUnsignedByte();
			in.readUnsignedShort(); // record version
			byte[] frag = new byte[in.readUnsignedShort()];
			in.readFully(frag);
			if (type != 0x16) {
				return null;
			}
			hs.write(frag);
			byte[] sofar = hs.toByteArray();
			if (needed < 0 && sofar.length >= 4) {
				needed = 4 + (((sofar[1] & 0xFF) << 16) | ((sofar[2] & 0xFF) << 8) | (sofar[3] & 0xFF));
			}
		}
		ByteBuffer b = ByteBuffer.wrap(hs.toByteArray());
		if ((b.get() & 0xFF) != 1) {
			return null;
		}
		b.position(4);
		int legacyVersion = b.getShort() & 0xFFFF;
		b.position(b.position() + 32);
		int sidLen = b.get() & 0xFF;
		b.position(b.position() + sidLen);
		int csLen = b.getShort() & 0xFFFF;
		List<Integer> suites = new ArrayList<>();
		for (int i = 0; i < csLen / 2; i++) {
			suites.add(b.getShort() & 0xFFFF);
		}
		int compLen = b.get() & 0xFF;
		List<Integer> comp = new ArrayList<>();
		for (int i = 0; i < compLen; i++) {
			comp.add(b.get() & 0xFF);
		}
		return new Hello(legacyVersion, List.copyOf(suites), List.copyOf(comp));
	}

	/** ServerHello (no extensions) followed by ServerHelloDone, in one record. */
	private static void writeReply(OutputStream out, Reply r) throws IOException {
		ByteArrayOutputStream body = new ByteArrayOutputStream();
		body.write(r.version() >>> 8);
		body.write(r.version());
		body.write(new byte[32]);         // server random
		body.write(0);                    // empty session id
		body.write(r.cipherSuite() >>> 8);
		body.write(r.cipherSuite());
		body.write(r.compression());

		ByteArrayOutputStream hs = new ByteArrayOutputStream();
		hs.write(2);                      // ServerHello
		int len = body.size();
		hs.write(len >>> 16);
		hs.write(len >>> 8);
		hs.write(len);
		body.writeTo(hs);
		hs.write(new byte[] {14, 0, 0, 0}); // ServerHelloDone

		out.write(0x16);
		out.write(r.version() >>> 8);
		out.write(r.version());
		out.write(hs.size() >>> 8);
		out.write(hs.size());
		hs.writeTo(out);
		out.flush();
	}

	@Override
	public void close() throws IOException {
		server.close();
	}
}
