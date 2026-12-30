package io.argus.agent;

import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.io.Writer;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.Charset;
import java.nio.charset.CharsetEncoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Non-blocking Servlet request and response tee wrappers with adaptive L1 (256 KB) / L2 (2 MB) bounds.
 * Passes all bytes straight through to the host container without delaying I/O.
 */
public final class ArgusPayloadWrappers {

    public static final int L1_PAYLOAD_BYTES = 262_144;
    public static final int MAX_PAYLOAD_BYTES = 2_097_152;

    private ArgusPayloadWrappers() {}

    static boolean shouldSkipBody(String contentType, String contentEncoding) {
        if (contentEncoding != null && !contentEncoding.isBlank()) {
            String enc = contentEncoding.trim().toLowerCase(Locale.ROOT);
            if (!enc.equals("identity")) {
                return true;
            }
        }
        if (contentType == null || contentType.isBlank()) {
            return false;
        }
        String media = contentType.split(";", 2)[0].trim().toLowerCase(Locale.ROOT);
        if (media.startsWith("image/")
                || media.startsWith("audio/")
                || media.startsWith("video/")
                || media.startsWith("font/")) {
            return true;
        }
        return media.equals("application/octet-stream")
                || media.equals("application/pdf")
                || media.equals("application/zip")
                || media.equals("application/gzip")
                || media.equals("application/x-tar")
                || media.equals("application/x-protobuf")
                || media.equals("multipart/form-data");
    }

    static final class BoundedCaptureBuffer {
        private final ByteArrayOutputStream buffer = new ByteArrayOutputStream(256);
        private boolean truncated = false;
        private int activeCap = MAX_PAYLOAD_BYTES;
        private int reserved = 0;

        private int resolvedCap() {
            int curSize = buffer.size();
            if (curSize >= L1_PAYLOAD_BYTES) {
                activeCap = Math.min(activeCap, SensorBridge.activePayloadLimitBytes());
                return Math.max(curSize, activeCap);
            }
            return activeCap;
        }

        private void syncReservation() {
            int curSize = buffer.size();
            if (curSize > reserved) {
                SensorBridge.reserveCaptureBytes(curSize - reserved);
                reserved = curSize;
            }
        }

        synchronized void append(int b) {
            if (buffer.size() < resolvedCap()) {
                buffer.write(b);
                syncReservation();
            } else {
                truncated = true;
            }
        }

        synchronized void append(byte[] bytes, int off, int len) {
            if (len <= 0) {
                return;
            }
            int remaining = resolvedCap() - buffer.size();
            if (remaining > 0) {
                int toCopy = Math.min(len, remaining);
                buffer.write(bytes, off, toCopy);
                syncReservation();
                if (len > remaining) {
                    truncated = true;
                }
            } else {
                truncated = true;
            }
        }

        synchronized byte[] toByteArray() {
            return buffer.toByteArray();
        }

        synchronized boolean isTruncated() {
            return truncated;
        }

        synchronized int reservedBytes() {
            return reserved;
        }

        synchronized void reset() {
            buffer.reset();
            truncated = false;
            activeCap = MAX_PAYLOAD_BYTES;
        }
    }

    public static final class ArgusRequestWrapper extends HttpServletRequestWrapper implements CapturedPayload {
        private final BoundedCaptureBuffer capture = new BoundedCaptureBuffer();
        private ServletInputStream wrappedStream;
        private BufferedReader wrappedReader;

        public ArgusRequestWrapper(HttpServletRequest request) {
            super(request);
        }

        @Override
        public ServletInputStream getInputStream() throws IOException {
            if (wrappedStream != null) {
                return wrappedStream;
            }
            ServletInputStream delegate = super.getInputStream();
            final boolean skip = shouldSkipBody(getContentType(), getHeader("Content-Encoding"));
            wrappedStream = new ServletInputStream() {
                @Override
                public int read() throws IOException {
                    int b = delegate.read();
                    if (!skip && b != -1) {
                        capture.append(b);
                    }
                    return b;
                }

                @Override
                public int read(byte[] b, int off, int len) throws IOException {
                    int read = delegate.read(b, off, len);
                    if (!skip && read > 0) {
                        capture.append(b, off, read);
                    }
                    return read;
                }

                @Override
                public boolean isFinished() {
                    return delegate.isFinished();
                }

                @Override
                public boolean isReady() {
                    return delegate.isReady();
                }

                @Override
                public void setReadListener(ReadListener readListener) {
                    delegate.setReadListener(readListener);
                }
            };
            return wrappedStream;
        }

        @Override
        public BufferedReader getReader() throws IOException {
            if (wrappedReader != null) {
                return wrappedReader;
            }
            String encoding = getCharacterEncoding();
            Charset charset = StandardCharsets.UTF_8;
            if (encoding != null && !encoding.isBlank()) {
                try {
                    charset = Charset.forName(encoding);
                } catch (Exception ignored) {
                    charset = StandardCharsets.UTF_8;
                }
            }
            wrappedReader = new BufferedReader(new InputStreamReader(getInputStream(), charset));
            return wrappedReader;
        }

        public byte[] capturedBytes() {
            return capture.toByteArray();
        }

        public boolean isPayloadTruncated() {
            return capture.isTruncated();
        }

        @Override
        public int reservedBytes() {
            return capture.reservedBytes();
        }
    }

    public static final class ArgusResponseWrapper extends HttpServletResponseWrapper implements CapturedPayload {
        private final BoundedCaptureBuffer capture = new BoundedCaptureBuffer();
        private ServletOutputStream wrappedStream;
        private PrintWriter wrappedWriter;

        public ArgusResponseWrapper(HttpServletResponse response) {
            super(response);
        }

        @Override
        public ServletOutputStream getOutputStream() throws IOException {
            if (wrappedStream != null) {
                return wrappedStream;
            }
            ServletOutputStream delegate = super.getOutputStream();
            wrappedStream = new ServletOutputStream() {
                @Override
                public void write(int b) throws IOException {
                    if (!shouldSkipBody(getContentType(), getHeader("Content-Encoding"))) {
                        capture.append(b);
                    }
                    delegate.write(b);
                }

                @Override
                public void write(byte[] b, int off, int len) throws IOException {
                    if (!shouldSkipBody(getContentType(), getHeader("Content-Encoding"))) {
                        capture.append(b, off, len);
                    }
                    delegate.write(b, off, len);
                }

                @Override
                public void flush() throws IOException {
                    delegate.flush();
                }

                @Override
                public void close() throws IOException {
                    delegate.close();
                }

                @Override
                public boolean isReady() {
                    return delegate.isReady();
                }

                @Override
                public void setWriteListener(WriteListener writeListener) {
                    delegate.setWriteListener(writeListener);
                }
            };
            return wrappedStream;
        }

        private CharsetEncoder activeEncoder;
        private Charset activeCharset;
        private char pendingHighSurrogate = 0;

        private Charset resolveCaptureCharset() {
            String encoding = getCharacterEncoding();
            if (encoding != null && !encoding.isBlank()) {
                try {
                    return Charset.forName(encoding);
                } catch (Exception ignored) {
                }
            }
            return StandardCharsets.UTF_8;
        }

        private void encodeChunk(char[] cbuf, int off, int len, boolean flushEnd) {
            if (shouldSkipBody(getContentType(), getHeader("Content-Encoding"))) {
                return;
            }
            Charset desired = resolveCaptureCharset();
            if (activeEncoder == null || !desired.equals(activeCharset)) {
                activeCharset = desired;
                activeEncoder = desired.newEncoder()
                        .onMalformedInput(CodingErrorAction.REPLACE)
                        .onUnmappableCharacter(CodingErrorAction.REPLACE);
            }
            char[] src = cbuf;
            int srcOff = off;
            int srcLen = len;
            if (pendingHighSurrogate != 0 && len > 0) {
                char[] combined = new char[len + 1];
                combined[0] = pendingHighSurrogate;
                System.arraycopy(cbuf, off, combined, 1, len);
                pendingHighSurrogate = 0;
                src = combined;
                srcOff = 0;
                srcLen = combined.length;
            }
            if (!flushEnd && srcLen > 0 && Character.isHighSurrogate(src[srcOff + srcLen - 1])) {
                pendingHighSurrogate = src[srcOff + srcLen - 1];
                srcLen -= 1;
            }
            if (srcLen > 0) {
                CharBuffer cb = CharBuffer.wrap(src, srcOff, srcLen);
                ByteBuffer bb = ByteBuffer.allocate(Math.max(64, (int) Math.ceil(srcLen * activeEncoder.maxBytesPerChar()) + 8));
                activeEncoder.encode(cb, bb, flushEnd);
                if (flushEnd) {
                    activeEncoder.flush(bb);
                }
                bb.flip();
                if (bb.hasRemaining()) {
                    capture.append(bb.array(), bb.arrayOffset() + bb.position(), bb.remaining());
                }
            } else if (flushEnd && pendingHighSurrogate != 0) {
                CharBuffer cb = CharBuffer.wrap(new char[]{pendingHighSurrogate});
                pendingHighSurrogate = 0;
                ByteBuffer bb = ByteBuffer.allocate(16);
                activeEncoder.encode(cb, bb, true);
                activeEncoder.flush(bb);
                bb.flip();
                if (bb.hasRemaining()) {
                    capture.append(bb.array(), bb.arrayOffset() + bb.position(), bb.remaining());
                }
            }
        }

        @Override
        public PrintWriter getWriter() throws IOException {
            if (wrappedWriter == null) {
                PrintWriter delegateWriter = super.getWriter();
                wrappedWriter = new PrintWriter(new Writer() {
                    @Override
                    public void write(char[] cbuf, int off, int len) throws IOException {
                        if (len > 0) {
                            encodeChunk(cbuf, off, len, false);
                        }
                        delegateWriter.write(cbuf, off, len);
                    }

                    @Override
                    public void flush() throws IOException {
                        encodeChunk(new char[0], 0, 0, true);
                        delegateWriter.flush();
                    }

                    @Override
                    public void close() throws IOException {
                        encodeChunk(new char[0], 0, 0, true);
                        delegateWriter.close();
                    }
                }, false);
            }
            return wrappedWriter;
        }

        @Override
        public void resetBuffer() {
            capture.reset();
            activeEncoder = null;
            pendingHighSurrogate = 0;
            super.resetBuffer();
        }

        @Override
        public void reset() {
            capture.reset();
            activeEncoder = null;
            pendingHighSurrogate = 0;
            super.reset();
        }

        @Override
        public void flushBuffer() throws IOException {
            if (wrappedWriter != null) {
                wrappedWriter.flush();
            }
            super.flushBuffer();
        }

        public byte[] capturedBytes() {
            return capture.toByteArray();
        }

        public boolean isPayloadTruncated() {
            return capture.isTruncated();
        }

        @Override
        public int reservedBytes() {
            return capture.reservedBytes();
        }
    }
}
