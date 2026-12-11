package io.argus.agent;

import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

/**
 * Non-blocking Servlet request and response tee wrappers bounded at 64 KB.
 * Passes all bytes straight through to the host container without delaying I/O.
 */
public final class ArgusPayloadWrappers {

    public static final int MAX_PAYLOAD_BYTES = 65_536;

    private ArgusPayloadWrappers() {}

    static final class BoundedCaptureBuffer {
        private final ByteArrayOutputStream buffer = new ByteArrayOutputStream(256);
        private boolean truncated = false;

        synchronized void append(int b) {
            if (buffer.size() < MAX_PAYLOAD_BYTES) {
                buffer.write(b);
            } else {
                truncated = true;
            }
        }

        synchronized void append(byte[] bytes, int off, int len) {
            if (len <= 0) {
                return;
            }
            int remaining = MAX_PAYLOAD_BYTES - buffer.size();
            if (remaining > 0) {
                int toCopy = Math.min(len, remaining);
                buffer.write(bytes, off, toCopy);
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
    }

    public static final class ArgusRequestWrapper extends HttpServletRequestWrapper {
        private final BoundedCaptureBuffer capture = new BoundedCaptureBuffer();
        private ServletInputStream wrappedStream;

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

        public byte[] capturedBytes() {
            return capture.toByteArray();
        }

        public boolean isPayloadTruncated() {
            return capture.isTruncated();
        }
    }

    public static final class ArgusResponseWrapper extends HttpServletResponseWrapper {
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
                String encoding = getCharacterEncoding();
                if (encoding == null || encoding.isBlank()) {
                    encoding = StandardCharsets.UTF_8.name();
                }
                wrappedWriter = new PrintWriter(new OutputStreamWriter(getOutputStream(), encoding), true);
            }
            return wrappedWriter;
        }

        @Override
        public void flushBuffer() throws IOException {
            if (wrappedWriter != null) {
                wrappedWriter.flush();
            }
            super.flushBuffer();
        }

        public byte[] capturedBytes() {
            if (wrappedWriter != null) {
                wrappedWriter.flush();
            }
            return capture.toByteArray();
        }

        public boolean isPayloadTruncated() {
            return capture.isTruncated();
        }
    }
}
