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
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;

/**
 * Non-blocking Servlet request and response tee wrappers with adaptive L1 (256 KB) / L2 (2 MB) bounds.
 * Passes all bytes straight through to the host container without delaying I/O.
 */
public final class ArgusPayloadWrappers {

    public static final int L1_PAYLOAD_BYTES = 262_144;
    public static final int MAX_PAYLOAD_BYTES = 2_097_152;

    private ArgusPayloadWrappers() {}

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
            wrappedStream = new ServletInputStream() {
                @Override
                public int read() throws IOException {
                    int b = delegate.read();
                    if (b != -1) {
                        capture.append(b);
                    }
                    return b;
                }

                @Override
                public int read(byte[] b, int off, int len) throws IOException {
                    int read = delegate.read(b, off, len);
                    if (read > 0) {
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
                    capture.append(b);
                    delegate.write(b);
                }

                @Override
                public void write(byte[] b, int off, int len) throws IOException {
                    capture.append(b, off, len);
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

        @Override
        public PrintWriter getWriter() throws IOException {
            if (wrappedWriter == null) {
                PrintWriter delegateWriter = super.getWriter();
                String encoding = getCharacterEncoding();
                Charset charset = StandardCharsets.UTF_8;
                if (encoding != null && !encoding.isBlank()) {
                    try {
                        charset = Charset.forName(encoding);
                    } catch (Exception ignored) {
                        charset = StandardCharsets.UTF_8;
                    }
                }
                final Charset captureCharset = charset;
                wrappedWriter = new PrintWriter(new Writer() {
                    @Override
                    public void write(char[] cbuf, int off, int len) throws IOException {
                        if (len > 0) {
                            byte[] encoded = new String(cbuf, off, len).getBytes(captureCharset);
                            capture.append(encoded, 0, encoded.length);
                        }
                        delegateWriter.write(cbuf, off, len);
                    }

                    @Override
                    public void flush() throws IOException {
                        delegateWriter.flush();
                    }

                    @Override
                    public void close() throws IOException {
                        delegateWriter.close();
                    }
                }, false);
            }
            return wrappedWriter;
        }

        @Override
        public void resetBuffer() {
            capture.reset();
            super.resetBuffer();
        }

        @Override
        public void reset() {
            capture.reset();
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
