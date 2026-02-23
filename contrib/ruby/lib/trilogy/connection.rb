# frozen_string_literal: true

require 'openssl'
require 'io/wait'

class Trilogy
  # Pure Ruby implementation of the MySQL wire protocol client.
  # This replaces the C extension (cext.c) with equivalent functionality.
  module Connection
    # Mixin that provides all the low-level MySQL protocol methods.
    # Included into the Trilogy class.

    EMPTY_BIN = ''.b.freeze

    # 256-entry lookup table: byte ordinal -> 2-byte replacement string (or nil).
    # Used by bytesplice-based escape for O(1) per-byte lookup.
    ESCAPE_LUT = Array.new(256)
    { 0x00 => '\\0'.b, 0x0a => '\\n'.b, 0x0d => '\\r'.b, 0x1a => '\\Z'.b,
      0x22 => '\\"'.b, 0x27 => "\\'".b, 0x5c => '\\\\'.b }.each { |b, r| ESCAPE_LUT[b] = r }
    ESCAPE_LUT.freeze

    private

    def _connect(raw_socket, encoding, charset, opts)
      @encoding = encoding
      @charset = charset
      @server_status = 0
      @server_version = ''
      @affected_rows = 0
      @last_insert_id = 0
      @warning_count = 0
      @last_gtid = nil
      @capabilities = 0
      @error_code = 0
      @error_message = nil
      @closed = false
      @read_timeout = nil
      @write_timeout = nil
      @max_allowed_packet = 0
      @connection_state = :ready
      @close_reason = nil # tracks whether close was user-initiated or error
      # Reusable I/O buffers to minimize allocations
      @read_buf = String.new(capacity: 65_536, encoding: ::Encoding::BINARY)
      @header_buf = String.new(capacity: 4, encoding: ::Encoding::BINARY)
      @packet_buf = String.new(capacity: 65_536, encoding: ::Encoding::BINARY)
      # Stream buffer for batching reads (reduces SSL overhead)
      @stream_buf = String.new(capacity: 65_536, encoding: ::Encoding::BINARY)
      @stream_offset = 0

      connopt = {}
      connopt[:ssl_mode] = opts[:ssl_mode] || Protocol::SSL_DISABLED if opts.key?(:ssl_mode)
      connopt[:connect_timeout] = opts[:connect_timeout] if opts[:connect_timeout]
      connopt[:read_timeout] = opts[:read_timeout] if opts[:read_timeout]
      connopt[:write_timeout] = opts[:write_timeout] if opts[:write_timeout]

      @read_timeout = opts[:read_timeout] ? opts[:read_timeout].to_f : nil
      @write_timeout = opts[:write_timeout] ? opts[:write_timeout].to_f : nil
      @connect_timeout = opts[:connect_timeout] ? opts[:connect_timeout].to_f : nil
      @max_allowed_packet = opts[:max_allowed_packet].to_i if opts[:max_allowed_packet]

      ssl_mode = opts[:ssl_mode] || 0

      # Dup the fd from the Ruby socket
      fd = raw_socket.fileno
      begin
        IO.sysopen('/dev/null', 'r')
      rescue StandardError
        nil
      end # fallback
      begin
        @io = raw_socket.dup
      rescue StandardError
        @io = IO.for_fd(fd.dup, 'rb+', autoclose: true)
      end

      # Set non-blocking
      @io.sync = true

      # Read the handshake packet
      handshake_data = read_full_packet(connect_timeout: @connect_timeout || @write_timeout)

      # Check if it's an error packet
      if handshake_data.getbyte(0) == Protocol::PACKET_ERR
        err = Protocol.parse_err_packet(handshake_data, Protocol::CAPABILITIES_PROTOCOL_41)
        @closed = true
        begin
          @io.close
        rescue StandardError
          nil
        end
        @io = nil
        exc = ProtocolError.from_code(
          err[:error_message].to_s.force_encoding('UTF-8'),
          err[:error_code]
        )
        raise exc
      end

      handshake = Protocol.parse_handshake(handshake_data)
      @capabilities = handshake[:capabilities]
      @server_status = handshake[:server_status]
      @server_version = handshake[:server_version].dup.force_encoding('UTF-8')

      # Build capability flags
      flags = 0
      flags |= Protocol::CAPABILITIES_CONNECT_WITH_DB if opts[:database]
      flags |= Protocol::CAPABILITIES_FOUND_ROWS if opts[:found_rows]
      flags |= Protocol::CAPABILITIES_MULTI_RESULTS unless opts[:multi_result] == false
      flags |= Protocol::CAPABILITIES_MULTI_STATEMENTS if opts[:multi_statement]

      # SSL negotiation
      if ssl_mode != 0 # not TRILOGY_SSL_DISABLED
        if handshake[:capabilities] & Protocol::CAPABILITIES_SSL != 0
          # Send SSL request packet
          ssl_request = Protocol.build_ssl_request_packet(flags, charset)
          write_packet(ssl_request, 1)

          # Upgrade to SSL
          upgrade_to_ssl(opts, ssl_mode)

          @capabilities |= Protocol::CAPABILITIES_SSL
          flags |= Protocol::CAPABILITIES_SSL
        elsif ssl_mode != SSL_PREFERRED_NOVERIFY
          raise SSLError, 'SSL required, not supported by server'
        end
      end

      # Send auth packet
      auth_payload = Protocol.build_auth_packet(
        opts[:username],
        opts[:password],
        opts[:database],
        charset,
        handshake[:auth_plugin] || 'mysql_native_password',
        handshake[:scramble],
        flags
      )
      write_packet(auth_payload, @ssl_upgraded ? 2 : 1)

      # Read auth response
      auth_response = read_full_packet
      handle_auth_response(auth_response, handshake, opts)
    end

    def handle_auth_response(data, handshake, opts)
      packet_type = data.getbyte(0)

      case packet_type
      when Protocol::PACKET_OK
        ok = Protocol.parse_ok_packet(data, @capabilities)
        apply_ok_packet(ok)
        nil

      when Protocol::PACKET_ERR
        err = Protocol.parse_err_packet(data, @capabilities)
        close_socket
        exc = ProtocolError.from_code(
          err[:error_message].to_s.force_encoding('UTF-8'),
          err[:error_code]
        )
        raise exc

      when Protocol::PACKET_EOF # auth switch request (0xfe)
        auth_switch = Protocol.parse_auth_switch_request(data, @capabilities)

        unless %w[mysql_native_password caching_sha2_password
                  mysql_clear_password].include?(auth_switch[:auth_plugin])
          close_socket
          raise ProtocolError, "Unsupported auth plugin: #{auth_switch[:auth_plugin]}"
        end

        # Update handshake with new auth plugin/scramble
        handshake = handshake.merge(
          auth_plugin: auth_switch[:auth_plugin],
          scramble: auth_switch[:scramble]
        )

        # Send auth switch response
        response_data = Protocol.build_auth_switch_response(
          opts[:password],
          auth_switch[:auth_plugin],
          auth_switch[:scramble],
          opts[:enable_cleartext_plugin]
        )
        write_packet(response_data, @sequence_number)

        # Read the response
        result = read_full_packet
        handle_auth_final(result, handshake, opts)

      when Protocol::PACKET_AUTH_MORE_DATA # 0x01
        handle_auth_more_data(data, handshake, opts)

      else
        close_socket
        raise ProtocolError, "Unexpected packet type during auth: 0x#{packet_type.to_s(16)}"
      end
    end

    def handle_auth_more_data(data, handshake, opts)
      auth_data = data.byteslice(1, data.bytesize - 1)
      raise ProtocolError, 'Empty auth_more_data' if auth_data.empty?

      byte = auth_data.getbyte(0)
      case byte
      when Protocol::FAST_AUTH_OK
        # Read the final OK packet
        final = read_full_packet
        handle_generic_response(final)

      when Protocol::FAST_AUTH_FAIL
        handle_fast_auth_fail(handshake, opts, auth_data)

      else
        close_socket
        raise ProtocolError, "Unexpected auth_more_data byte: #{byte}"
      end
    end

    def handle_fast_auth_fail(handshake, opts, auth_data)
      password = opts[:password]
      use_ssl = @ssl_upgraded
      has_unix_socket = opts.key?(:socket) && !opts.key?(:host)

      # No password - send empty cleartext
      if password.nil? || password.empty?
        write_packet(Protocol.build_clear_password_packet(nil), @sequence_number)
        final = read_full_packet
        handle_generic_response(final)
        return
      end

      if use_ssl || has_unix_socket
        # Send cleartext password over encrypted connection or unix socket
        write_packet(Protocol.build_clear_password_packet(password), @sequence_number)
        final = read_full_packet
        handle_generic_response(final)
        return
      end

      # Need to use public key encryption
      # auth_data here starts with FAST_AUTH_FAIL byte (0x04).
      # A public key would follow if auth_data has substantial content beyond the marker.
      # Typically, the public key is sent separately after we request it.
      if auth_data.bytesize > 2 && auth_data.getbyte(1) == 0x2d # '-' starts "-----BEGIN PUBLIC KEY-----"
        public_key_data = auth_data.byteslice(1, auth_data.bytesize - 1)
      else
        # Request public key from server
        write_packet([Protocol::CACHING_SHA2_REQUEST_PUBLIC_KEY].pack('C'), @sequence_number)
        key_packet = read_full_packet

        if key_packet.getbyte(0) == Protocol::PACKET_ERR
          err = Protocol.parse_err_packet(key_packet, @capabilities)
          close_socket
          raise ProtocolError.from_code(err[:error_message].to_s.force_encoding('UTF-8'), err[:error_code])
        end

        if key_packet.getbyte(0) != Protocol::PACKET_AUTH_MORE_DATA || key_packet.bytesize < 2
          close_socket
          raise ProtocolError, 'Expected auth_more_data with public key'
        end

        public_key_data = key_packet.byteslice(1, key_packet.bytesize - 1)
      end

      encrypted = Protocol.encrypt_password_with_public_key(password, handshake[:scramble], public_key_data)
      write_packet(encrypted, @sequence_number)

      final = read_full_packet
      handle_generic_response(final)
    end

    def handle_auth_final(data, handshake, opts)
      packet_type = data.getbyte(0)

      case packet_type
      when Protocol::PACKET_OK
        ok = Protocol.parse_ok_packet(data, @capabilities)
        apply_ok_packet(ok)

      when Protocol::PACKET_ERR
        err = Protocol.parse_err_packet(data, @capabilities)
        close_socket
        raise ProtocolError.from_code(
          err[:error_message].to_s.force_encoding('UTF-8'),
          err[:error_code]
        )

      when Protocol::PACKET_AUTH_MORE_DATA
        handle_auth_more_data(data, handshake, opts)

      else
        close_socket
        raise ProtocolError, "Unexpected packet during auth: 0x#{packet_type.to_s(16)}"
      end
    end

    def apply_ok_packet(ok)
      @affected_rows = ok[:affected_rows]
      @last_insert_id = ok[:last_insert_id]
      @warning_count = ok[:warning_count]
      @server_status = ok[:status_flags]
      return unless ok[:last_gtid] && !ok[:last_gtid].empty?

      @last_gtid = ok[:last_gtid]
    end

    # Parse and apply OK packet directly from buffer at offset, minimizing allocations.
    # Does not create byteslice or Hash intermediates.
    def apply_ok_packet_inline(buf, base, pkt_len)
      offset = base + 1 # skip 0x00 or 0xfe marker

      # affected_rows (lenenc int)
      first = buf.getbyte(offset)
      if first < 0xfb
        @affected_rows = first
        offset += 1
      elsif first == 0xfc
        @affected_rows = buf.getbyte(offset + 1) | (buf.getbyte(offset + 2) << 8)
        offset += 3
      elsif first == 0xfd
        @affected_rows = buf.getbyte(offset + 1) | (buf.getbyte(offset + 2) << 8) | (buf.getbyte(offset + 3) << 16)
        offset += 4
      elsif first == 0xfe
        @affected_rows = Protocol.read_uint64(buf, offset + 1)
        offset += 9
      else
        @affected_rows = 0
        offset += 1
      end

      # last_insert_id (lenenc int)
      first = buf.getbyte(offset)
      if first < 0xfb
        @last_insert_id = first
        offset += 1
      elsif first == 0xfc
        @last_insert_id = buf.getbyte(offset + 1) | (buf.getbyte(offset + 2) << 8)
        offset += 3
      elsif first == 0xfd
        @last_insert_id = buf.getbyte(offset + 1) | (buf.getbyte(offset + 2) << 8) | (buf.getbyte(offset + 3) << 16)
        offset += 4
      elsif first == 0xfe
        @last_insert_id = Protocol.read_uint64(buf, offset + 1)
        offset += 9
      else
        @last_insert_id = 0
        offset += 1
      end

      # status_flags (2 bytes) + warning_count (2 bytes) - if PROTOCOL_41
      if @capabilities & Protocol::CAPABILITIES_PROTOCOL_41 != 0
        @server_status = buf.getbyte(offset) | (buf.getbyte(offset + 1) << 8)
        offset += 2
        @warning_count = buf.getbyte(offset) | (buf.getbyte(offset + 1) << 8)
        offset += 2
      end

      # Check for session tracking / GTID
      pkt_end = base + pkt_len
      return unless offset < pkt_end && (@server_status & Protocol::SERVER_STATUS_SESSION_STATE_CHANGED) != 0

      # Parse session state info for GTID
      # info string (lenenc)
      first = buf.getbyte(offset)
      if first < 0xfb
        offset += 1 + first
      elsif first == 0xfc
        l = buf.getbyte(offset + 1) | (buf.getbyte(offset + 2) << 8)
        offset += 3 + l
      elsif first == 0xfd
        l = buf.getbyte(offset + 1) | (buf.getbyte(offset + 2) << 8) | (buf.getbyte(offset + 3) << 16)
        offset += 4 + l
      elsif first == 0xfe
        l = Protocol.read_uint64(buf, offset + 1)
        offset += 9 + l
      else
        offset += 1
      end

      # session state data (lenenc string)
      return unless offset < pkt_end

      # Delegate to full parser for GTID tracking (rare path, allocations OK)
      data = buf.byteslice(base, pkt_len)
      ok = Protocol.parse_ok_packet(data, @capabilities)
      return unless ok[:last_gtid] && !ok[:last_gtid].empty?

      @last_gtid = ok[:last_gtid]
    end

    def handle_generic_response(data, context = nil)
      case data.getbyte(0)
      when Protocol::PACKET_OK
        ok = Protocol.parse_ok_packet(data, @capabilities)
        apply_ok_packet(ok)
      when Protocol::PACKET_ERR
        err = Protocol.parse_err_packet(data, @capabilities)
        @error_code = err[:error_code]
        @error_message = err[:error_message]
        raise_protocol_error(err, context)
      else
        raise ProtocolError, "Unexpected packet type: 0x#{data.getbyte(0).to_s(16)}"
      end
    end

    def raise_protocol_error(err, context = nil)
      msg = err[:error_message].to_s.force_encoding('UTF-8')
      full_msg = context ? "#{context}: #{err[:error_code]}: #{msg}" : msg
      exc = ProtocolError.from_code(full_msg, err[:error_code])
      raise exc
    end

    # -----------------------------------------------------------------------
    # SSL upgrade
    # -----------------------------------------------------------------------

    def upgrade_to_ssl(opts, ssl_mode)
      _do_ssl_upgrade(opts, ssl_mode)
    rescue SSLError
      raise
    rescue OpenSSL::SSL::SSLError => e
      close_socket
      raise SSLError, "SSL Error: #{_extract_ssl_error(e.message)}"
    rescue OpenSSL::OpenSSLError => e
      close_socket
      raise SSLError, "SSL Error: #{_extract_ssl_error(e.message)}"
    end

    # Extract the core error message from verbose OpenSSL error strings.
    # Converts various OpenSSL error formats to match the C extension's output.
    # e.g. "SSL_connect returned=1 errno=0 state=error: certificate verify failed"
    # => "certificate verify failed"
    # e.g. "SSL_CTX_set_cipher_list: no cipher match"
    # => "no cipher match"
    def _extract_ssl_error(msg)
      if msg =~ /state=error:\s*(.+)/
        ::Regexp.last_match(1).strip
      elsif msg =~ /:\s*(.+)/
        ::Regexp.last_match(1).strip
      else
        msg
      end
    end

    def _do_ssl_upgrade(opts, ssl_mode)
      ctx = OpenSSL::SSL::SSLContext.new
      ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE

      # TLS version configuration
      tls_min = opts[:tls_min_version]
      tls_max = opts[:tls_max_version]

      # Map trilogy TLS version constants to OpenSSL method constraints
      min_version = tls_version_to_openssl(tls_min) if tls_min && tls_min > 0
      max_version = tls_version_to_openssl(tls_max) if tls_max && tls_max > 0

      ctx.min_version = (min_version || OpenSSL::SSL::TLS1_2_VERSION)

      ctx.max_version = max_version if max_version

      # Cipher configuration
      ctx.ciphers = (opts[:ssl_cipher] || 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:' \
                                    'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:' \
                                    'ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305')

      ctx.ciphersuites = opts[:tls_ciphersuites] if opts[:tls_ciphersuites] && ctx.respond_to?(:ciphersuites=)

      # Verification mode based on ssl_mode
      case ssl_mode
      when SSL_VERIFY_IDENTITY, SSL_VERIFY_CA
        ctx.verify_mode = OpenSSL::SSL::VERIFY_PEER
      when SSL_REQUIRED_NOVERIFY, SSL_PREFERRED_NOVERIFY
        ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
      end

      # CA configuration
      if opts[:ssl_ca] || opts[:ssl_capath]
        ctx.ca_file = opts[:ssl_ca] if opts[:ssl_ca]
        ctx.ca_path = opts[:ssl_capath] if opts[:ssl_capath]
      else
        ctx.set_params(verify_mode: ctx.verify_mode) # loads default CA
      end

      # Client cert/key
      ctx.cert = OpenSSL::X509::Certificate.new(File.read(opts[:ssl_cert])) if opts[:ssl_cert]
      ctx.key = OpenSSL::PKey::RSA.new(File.read(opts[:ssl_key])) if opts[:ssl_key]

      ssl_socket = OpenSSL::SSL::SSLSocket.new(@io, ctx)
      ssl_socket.sync_close = false

      ssl_socket.hostname = opts[:host] if opts[:host] && ssl_mode == SSL_VERIFY_IDENTITY

      ssl_socket.connect_nonblock(exception: false)

      # Complete handshake with wait loop
      loop do
        result = ssl_socket.connect_nonblock(exception: false)
        break if result == ssl_socket

        case result
        when :wait_readable
          wait_readable(ssl_socket)
        when :wait_writable
          wait_writable(ssl_socket)
        else
          break
        end
      end

      # Hostname verification
      if ssl_mode == SSL_VERIFY_IDENTITY
        raise SSLError, 'SSL: certificate verify failed' unless opts[:host]
        unless OpenSSL::SSL.verify_certificate_identity(ssl_socket.peer_cert, opts[:host])
          raise SSLError, 'SSL: hostname mismatch'
        end
      end

      @io = ssl_socket
      @ssl_upgraded = true
    end

    def tls_version_to_openssl(version)
      case version
      when 1 then OpenSSL::SSL::TLS1_VERSION
      when 2 then OpenSSL::SSL::TLS1_1_VERSION
      when 3 then OpenSSL::SSL::TLS1_2_VERSION
      when 4
        raise SSLError, 'TLS 1.3 not supported' unless defined?(OpenSSL::SSL::TLS1_3_VERSION)

        OpenSSL::SSL::TLS1_3_VERSION

      end
    end

    # -----------------------------------------------------------------------
    # Packet I/O
    # -----------------------------------------------------------------------

    def read_full_packet(connect_timeout: nil, into: nil)
      # Read 4-byte header from stream
      ensure_stream_available(4, connect_timeout)
      off = @stream_offset
      payload_len = @stream_buf.getbyte(off) | (@stream_buf.getbyte(off + 1) << 8) | (@stream_buf.getbyte(off + 2) << 16)
      @sequence_number = (@stream_buf.getbyte(off + 3) + 1) & 0xff
      @stream_offset = off + 4

      if payload_len == 0
        if into
          into.clear
          return into
        end
        return ''.b
      end

      # Ensure payload is available in stream buffer
      ensure_stream_available(payload_len, connect_timeout)

      # For non-multi-packet (common case), avoid byteslice by returning
      # stream buffer offset info or doing a single copy
      if payload_len < Protocol::MAX_PACKET_LEN
        if into
          # Copy into target buffer without intermediate byteslice
          _copy_stream_to_buf(into, @stream_offset, payload_len)
          @stream_offset += payload_len
          return into
        else
          payload = @stream_buf.byteslice(@stream_offset, payload_len)
          @stream_offset += payload_len
          return payload
        end
      end

      # Multi-packet path (payloads >= 16MB): rare, allocating is fine
      payload = @stream_buf.byteslice(@stream_offset, payload_len)
      @stream_offset += payload_len

      while payload_len == Protocol::MAX_PACKET_LEN
        ensure_stream_available(4)
        off = @stream_offset
        payload_len = @stream_buf.getbyte(off) | (@stream_buf.getbyte(off + 1) << 8) | (@stream_buf.getbyte(off + 2) << 16)
        @sequence_number = (@stream_buf.getbyte(off + 3) + 1) & 0xff
        @stream_offset = off + 4
        next unless payload_len > 0

        ensure_stream_available(payload_len)
        payload << @stream_buf.byteslice(@stream_offset, payload_len)
        @stream_offset += payload_len
      end

      if into
        into.replace(payload)
        into
      else
        payload
      end
    end

    # Read the next packet's header and return (payload_offset, payload_len) into @stream_buf.
    # The payload data lives at @stream_buf[payload_offset, payload_len].
    # ONLY works for non-multi-packet payloads (< 16MB).
    # Returns nil for empty payloads.
    def read_packet_inline(connect_timeout: nil)
      ensure_stream_available(4, connect_timeout)
      off = @stream_offset
      payload_len = @stream_buf.getbyte(off) | (@stream_buf.getbyte(off + 1) << 8) | (@stream_buf.getbyte(off + 2) << 16)
      @sequence_number = (@stream_buf.getbyte(off + 3) + 1) & 0xff
      @stream_offset = off + 4

      return 0 if payload_len == 0

      ensure_stream_available(payload_len, connect_timeout)
      pkt_offset = @stream_offset
      @stream_offset += payload_len
      # Return payload_len; caller accesses @stream_buf at pkt_offset
      # Store for caller
      @_inline_pkt_offset = pkt_offset
      payload_len
    end

    # Read exactly n bytes, returning a new String (allocating path)
    def read_bytes(n, connect_timeout: nil)
      ensure_stream_available(n, connect_timeout)
      result = @stream_buf.byteslice(@stream_offset, n)
      @stream_offset += n
      result
    end

    # Read exactly n bytes into an existing buffer (non-allocating path).
    # Replaces the buffer contents.
    def read_bytes_into(buf, n, connect_timeout: nil)
      ensure_stream_available(n, connect_timeout)
      _copy_stream_to_buf(buf, @stream_offset, n)
      @stream_offset += n
      buf
    end

    # Copy n bytes from @stream_buf at src_offset into buf (replacing buf contents)
    # without creating an intermediate byteslice String.
    def _copy_stream_to_buf(buf, src_offset, n)
      if n <= 32
        # For small copies, use getbyte/setbyte (zero allocation)
        buf.clear
        i = 0
        while i < n
          buf << @stream_buf.getbyte(src_offset + i)
          i += 1
        end
      else
        # For larger copies, byteslice is faster despite allocation
        buf.replace(@stream_buf.byteslice(src_offset, n))
      end
    end

    # Ensure at least n bytes are available in the stream buffer from @stream_offset.
    # Compacts the buffer and reads from IO as needed.
    def ensure_stream_available(n, connect_timeout = nil)
      avail = @stream_buf.bytesize - @stream_offset
      return if avail >= n

      needed = n - avail
      timeout = connect_timeout || @read_timeout

      # Compact: discard consumed data from front of buffer
      if @stream_offset > 0
        @stream_buf[0, @stream_offset] = EMPTY_BIN
        @stream_offset = 0
      end

      rb = @read_buf

      while @stream_buf.bytesize < n
        begin
          chunk = @io.read_nonblock([needed, 65_536].max, rb, exception: false)
        rescue IOError, Errno::EBADF
          raise EOFError, 'TRILOGY_CLOSED_CONNECTION'
        rescue Errno::ECONNRESET
          close_socket
          raise SyscallError.from_errno(Errno::ECONNRESET::Errno, 'TRILOGY_CLOSED_CONNECTION')
        rescue OpenSSL::SSL::SSLError => e
          close_socket
          raise SSLError, "SSL Error: #{e.message}"
        end

        case chunk
        when :wait_readable
          wait_readable(@io, timeout)
        when nil
          raise EOFError, 'TRILOGY_CLOSED_CONNECTION: unexpected EOF'
        else
          @stream_buf << rb
          needed = n - @stream_buf.bytesize
        end
      end
    end

    def write_packet(payload, seq)
      total = payload.bytesize
      if total < Protocol::MAX_PACKET_LEN
        # Common case: single packet. Write header + payload in one call.
        # Build 4-byte header directly into write buffer to avoid allocations.
        wb = @_write_buf ||= String.new(capacity: 65_536, encoding: ::Encoding::BINARY)
        wb.clear
        wb << (total & 0xff)
        wb << ((total >> 8) & 0xff)
        wb << ((total >> 16) & 0xff)
        wb << (seq & 0xff)
        wb << payload
        @sequence_number = (seq + 1) & 0xff
        write_bytes(wb)
      else
        # Multi-packet path: delegate to Protocol.build_packet
        data, @sequence_number = Protocol.build_packet(payload, seq)
        write_bytes(data)
      end
    end

    def write_bytes(data)
      offset = 0
      total = data.bytesize
      # Use a view variable that we only re-slice when needed
      view = data
      while offset < total
        begin
          written = @io.write_nonblock(view, exception: false)
        rescue IOError, Errno::EBADF, Errno::EPIPE
          close_socket
          raise EOFError, 'TRILOGY_CLOSED_CONNECTION: EPIPE'
        rescue Errno::ECONNRESET
          close_socket
          raise SyscallError.from_errno(Errno::ECONNRESET::Errno, 'TRILOGY_CLOSED_CONNECTION')
        rescue OpenSSL::SSL::SSLError => e
          close_socket
          raise SSLError, "SSL Error: #{e.message}"
        end

        case written
        when :wait_writable
          wait_writable(@io, @write_timeout)
        when Integer
          offset += written
          # Only create a new view if we have remaining data to write
          view = data.byteslice(offset, total - offset) if offset < total
        end
      end
    end

    def wait_readable(io, timeout = nil)
      actual_io = io.respond_to?(:to_io) ? io.to_io : io
      effective_timeout = timeout || @read_timeout
      raise TimeoutError, 'Timed out waiting for readable' unless actual_io.wait_readable(effective_timeout)
    rescue ::Exception => e
      # Timeout::ExitException inherits from Exception (not StandardError).
      # If we get interrupted mid-read, the connection is left in an
      # indeterminate protocol state and must be considered dirty.
      @connection_state = :dirty unless e.is_a?(TimeoutError)
      raise
    end

    def wait_writable(io, timeout = nil)
      actual_io = io.respond_to?(:to_io) ? io.to_io : io
      effective_timeout = timeout || @write_timeout
      raise TimeoutError, 'Timed out waiting for writable' unless actual_io.wait_writable(effective_timeout)
    rescue ::Exception => e
      @connection_state = :dirty unless e.is_a?(TimeoutError)
      raise
    end

    def close_socket(reason = :error)
      if @io
        begin
          @io.close
        rescue StandardError
        end
        @io = nil
      end
      @closed = true
      @close_reason = reason
      # Reset stream buffer
      return unless @stream_buf

      @stream_buf.clear
      @stream_offset = 0
    end

    # -----------------------------------------------------------------------
    # Public API methods (these are called from Trilogy class)
    # -----------------------------------------------------------------------

    public

    def query(sql)
      ensure_open

      sql = sql.encode(@encoding) if sql.encoding != @encoding && sql.encoding != ::Encoding::BINARY

      # Calculate payload size (CMD_QUERY byte + sql bytes) for max_allowed_packet check
      payload_size = 1 + sql.bytesize
      if @max_allowed_packet > 0 && payload_size >= @max_allowed_packet
        raise QueryError, 'trilogy_query_send: TRILOGY_MAX_PACKET_EXCEEDED'
      end

      begin
        # Build and write packet directly to avoid separate payload allocation
        if payload_size < Protocol::MAX_PACKET_LEN
          wb = @_write_buf ||= String.new(capacity: 65_536, encoding: ::Encoding::BINARY)
          wb.clear
          # 4-byte header
          wb << (payload_size & 0xff)
          wb << ((payload_size >> 8) & 0xff)
          wb << ((payload_size >> 16) & 0xff)
          wb << 0 # sequence number 0
          # Payload: CMD_QUERY + sql
          wb << Protocol::CMD_QUERY
          wb << sql
          @sequence_number = 1
          write_bytes(wb)
        else
          payload = Protocol.build_query_packet(sql)
          write_packet(payload, 0)
        end
      rescue Error
        raise
      rescue StandardError => e
        raise QueryError, "trilogy_query_send: #{e.message}"
      end
      read_query_response
    end

    def ping
      ensure_open
      write_packet(Protocol.build_ping_packet, 0)
      data = read_full_packet
      handle_generic_response(data)
      true
    end

    def change_db(database)
      ensure_open
      write_packet(Protocol.build_change_db_packet(database), 0)
      data = read_full_packet
      handle_generic_response(data)
      true
    end

    alias select_db change_db

    def set_server_option(option)
      ensure_open
      write_packet(Protocol.build_set_option_packet(option), 0)
      data = read_full_packet

      case data.getbyte(0)
      when Protocol::PACKET_OK, Protocol::PACKET_EOF
        # For set_option, the response may be an EOF packet (not OK) in non-DEPRECATE_EOF mode
        if data.getbyte(0) == Protocol::PACKET_EOF && data.bytesize < 9
          eof = Protocol.parse_eof_packet(data, @capabilities)
          @warning_count = eof[:warning_count]
          @server_status = eof[:status_flags]
        else
          ok = Protocol.parse_ok_packet(data, @capabilities)
          apply_ok_packet(ok)
        end
      when Protocol::PACKET_ERR
        err = Protocol.parse_err_packet(data, @capabilities)
        raise_protocol_error(err, 'trilogy_set_option_recv')
      else
        raise ProtocolError, 'Unexpected response to set_server_option'
      end
      true
    end

    def escape(str)
      ensure_open

      str_enc = str.encoding
      raise ::Encoding::CompatibilityError, 'input string must be ASCII-compatible' unless str_enc.ascii_compatible?

      if @server_status & Protocol::SERVER_STATUS_NO_BACKSLASH_ESCAPES != 0
        str.gsub("'", "''")
      else
        # Bytesplice-based escape: dup + force_encoding to binary, then
        # scan backward splicing 2-byte replacements in-place (so offsets
        # stay valid). The <= 0x5c guard skips the LUT lookup for the
        # majority of bytes since all 7 escapable bytes are <= 92.
        buf = str.dup
        buf.force_encoding(::Encoding::BINARY)
        i = buf.bytesize - 1
        while i >= 0
          b = buf.getbyte(i)
          if b <= 0x5c
            repl = ESCAPE_LUT[b]
            buf.bytesplice(i, 1, repl) if repl
          end
          i -= 1
        end
        buf.force_encoding(str_enc)
        buf
      end
    end

    def close
      return nil if @io.nil?

      begin
        write_packet(Protocol.build_quit_packet, 0)
      rescue StandardError
      end

      close_socket(:user)
      nil
    end

    def closed?
      @io.nil? || @closed
    end

    def check
      ensure_open
      # Peek at socket to see if it's alive
      # For SSL sockets, we need the underlying IO for recv
      actual_io = if @io.respond_to?(:to_io)
                    @io.to_io
                  else
                    @io
                  end

      begin
        if actual_io.respond_to?(:recv_nonblock)
          result = actual_io.recv_nonblock(1, Socket::MSG_PEEK, exception: false)
          case result
          when :wait_readable
            true # socket is alive, just no data
          when nil, ''
            close_socket
            raise EOFError, 'TRILOGY_CLOSED_CONNECTION'
          else
            true
          end
        else
          # Fallback for non-socket IO
          if actual_io.wait_readable(0)
            close_socket
            raise EOFError, 'TRILOGY_CLOSED_CONNECTION'
          end
          true
        end
      rescue Errno::EAGAIN, Errno::EWOULDBLOCK
        true
      rescue IOError, Errno::EBADF, Errno::ECONNRESET, Errno::EPIPE
        close_socket
        raise EOFError, 'TRILOGY_CLOSED_CONNECTION'
      end
    end

    def discard!
      return true if @io.nil?

      begin
        if @io.respond_to?(:to_io)
          actual_io = begin
            @io.to_io
          rescue StandardError
            nil
          end
          begin
            actual_io&.close
          rescue StandardError
            nil
          end
        else
          begin
            @io.close
          rescue StandardError
            nil
          end
        end
      rescue StandardError
      end
      @io = nil
      @closed = true
      @close_reason = :user
      true
    end

    def last_insert_id
      ensure_open
      @last_insert_id
    end

    def affected_rows
      ensure_open
      @affected_rows
    end

    def warning_count
      ensure_open
      @warning_count
    end

    def last_gtid
      ensure_open
      @last_gtid
    end

    def query_flags
      @query_flags
    end

    def query_flags=(flags)
      @query_flags = flags
    end

    def read_timeout
      ensure_open
      @read_timeout || 0.0
    end

    def read_timeout=(val)
      ensure_open
      @read_timeout = val.nil? ? nil : val.to_f
      @read_timeout = nil if @read_timeout == 0.0
      val
    end

    def write_timeout
      ensure_open
      @write_timeout || 0.0
    end

    def write_timeout=(val)
      ensure_open
      @write_timeout = val.nil? ? nil : val.to_f
      @write_timeout = nil if @write_timeout == 0.0
      val
    end

    def server_status
      ensure_open
      @server_status
    end

    def server_version
      ensure_open
      @server_version
    end

    def more_results_exist?
      ensure_open
      _more_results?
    end

    def next_result
      ensure_open
      return nil unless _more_results?

      read_query_response
    end

    def abandon_results!
      ensure_open
      count = 0
      while _more_results?
        count += 1
        drain_result_set
      end
      count
    end

    private

    def ensure_open
      if @io.nil? || @closed
        raise EOFError, 'TRILOGY_CLOSED_CONNECTION' if @close_reason == :error

        raise ConnectionClosed, 'Attempted to use closed connection'
      end
      return unless @connection_state == :dirty

      close_socket
      raise EOFError, 'TRILOGY_CLOSED_CONNECTION'
    end

    def _more_results?
      (@server_status & Protocol::SERVER_STATUS_MORE_RESULTS_EXISTS) != 0
    end

    def read_query_response
      start_time = Process.clock_gettime(Process::CLOCK_MONOTONIC)

      # Read first response packet inline to avoid byteslice allocation
      first_pkt_len = read_packet_inline
      first_pkt_off = @_inline_pkt_offset

      first_byte = @stream_buf.getbyte(first_pkt_off)
      case first_byte
      when Protocol::PACKET_OK
        data = @stream_buf.byteslice(first_pkt_off, first_pkt_len)
        ok = Protocol.parse_ok_packet(data, @capabilities)
        apply_ok_packet(ok)

        query_time = Process.clock_gettime(Process::CLOCK_MONOTONIC) - start_time

        result = Result.new
        result.instance_variable_set(:@fields, [])
        result.instance_variable_set(:@rows, [])
        result.instance_variable_set(:@query_time, query_time)
        result.instance_variable_set(:@affected_rows, ok[:affected_rows])
        result.instance_variable_set(:@last_insert_id, ok[:last_insert_id])
        result

      when Protocol::PACKET_ERR
        data = @stream_buf.byteslice(first_pkt_off, first_pkt_len)
        err = Protocol.parse_err_packet(data, @capabilities)
        @error_code = err[:error_code]
        @error_message = err[:error_message]
        raise_protocol_error(err, 'trilogy_query_recv')

      else
        # Result set - parse column count inline from stream buffer
        column_count = Protocol.read_lenenc_int_single(@stream_buf, first_pkt_off)

        query_time = Process.clock_gettime(Process::CLOCK_MONOTONIC) - start_time

        # Read column definitions
        columns = Array.new(column_count)
        column_names = Array.new(column_count)

        column_count.times do |i|
          read_packet_inline
          col_off = @_inline_pkt_offset
          col = Protocol.parse_column_packet_inline(@stream_buf, col_off)
          columns[i] = col
          name = col[Cast::COL_NAME]
          name.force_encoding(@encoding) if @encoding
          name.freeze
          column_names[i] = name
        end

        # If server doesn't support DEPRECATE_EOF, read the EOF packet after columns
        unless @capabilities & Protocol::CAPABILITIES_DEPRECATE_EOF != 0
          eof_len = read_packet_inline
          eof_off = @_inline_pkt_offset
          if @stream_buf.getbyte(eof_off) == Protocol::PACKET_EOF && eof_len < 9
            @warning_count = @stream_buf.getbyte(eof_off + 1) | (@stream_buf.getbyte(eof_off + 2) << 8)
            @server_status = @stream_buf.getbyte(eof_off + 3) | (@stream_buf.getbyte(eof_off + 4) << 8)
          end
        end

        # Read rows
        cast_options = load_cast_options
        rows = []
        flatten = cast_options[:flatten_rows]
        do_cast = cast_options[:cast]
        dep_eof = @capabilities & Protocol::CAPABILITIES_DEPRECATE_EOF != 0

        # Precompute Ruby encodings per column for the no-cast string path.
        col_encodings = Array.new(column_count) { |i| Cast::CHARSET_TO_ENCODING[columns[i][Cast::COL_CHARSET]] }

        # Cache ivars in locals for the tight row loop
        sbuf = @stream_buf

        begin
          loop do
            # --- Inlined read_packet_inline ---
            # Fast path: check if 4 header bytes are already buffered
            ensure_stream_available(4) if sbuf.bytesize - @stream_offset < 4
            hdr_off = @stream_offset
            pkt_len = sbuf.getbyte(hdr_off) | (sbuf.getbyte(hdr_off + 1) << 8) | (sbuf.getbyte(hdr_off + 2) << 16)
            @sequence_number = (sbuf.getbyte(hdr_off + 3) + 1) & 0xff
            @stream_offset = hdr_off + 4

            break if pkt_len == 0

            # Fast path: check if payload is already buffered
            ensure_stream_available(pkt_len) if sbuf.bytesize - @stream_offset < pkt_len
            pkt_off = @stream_offset
            @stream_offset += pkt_len

            # Check for EOF/OK end-of-rows marker.
            first_byte = sbuf.getbyte(pkt_off)
            if first_byte == Protocol::PACKET_EOF && pkt_len < 9
              if dep_eof
                apply_ok_packet_inline(sbuf, pkt_off, pkt_len)
              else
                @warning_count = sbuf.getbyte(pkt_off + 1) | (sbuf.getbyte(pkt_off + 2) << 8)
                @server_status = sbuf.getbyte(pkt_off + 3) | (sbuf.getbyte(pkt_off + 4) << 8)
              end
              break
            elsif first_byte == Protocol::PACKET_ERR
              pkt_data = sbuf.byteslice(pkt_off, pkt_len)
              err = Protocol.parse_err_packet(pkt_data, @capabilities)
              @error_code = err[:error_code]
              @error_message = err[:error_message]
              raise_protocol_error(err, 'trilogy_query_recv')
            end

            # --- Inlined row value parsing ---
            offset = pkt_off

            if do_cast
              # Cast path: delegate to Cast module for type-specific parsing
              if flatten
                i = 0
                while i < column_count
                  fb = sbuf.getbyte(offset)
                  if fb == 0xfb
                    rows << nil
                    offset += 1
                  elsif fb < 0xfb
                    offset += 1
                    rows << Cast.cast_value_from_buffer(sbuf, offset, fb, columns[i], cast_options)
                    offset += fb
                  elsif fb == 0xfc
                    vl = sbuf.getbyte(offset + 1) | (sbuf.getbyte(offset + 2) << 8)
                    offset += 3
                    rows << Cast.cast_value_from_buffer(sbuf, offset, vl, columns[i], cast_options)
                    offset += vl
                  elsif fb == 0xfd
                    vl = sbuf.getbyte(offset + 1) | (sbuf.getbyte(offset + 2) << 8) | (sbuf.getbyte(offset + 3) << 16)
                    offset += 4
                    rows << Cast.cast_value_from_buffer(sbuf, offset, vl, columns[i], cast_options)
                    offset += vl
                  elsif fb == 0xfe
                    vl = Protocol.read_uint64(sbuf, offset + 1)
                    offset += 9
                    rows << Cast.cast_value_from_buffer(sbuf, offset, vl, columns[i], cast_options)
                    offset += vl
                  end
                  i += 1
                end
              else
                row = Array.new(column_count)
                i = 0
                while i < column_count
                  fb = sbuf.getbyte(offset)
                  if fb == 0xfb
                    row[i] = nil
                    offset += 1
                  elsif fb < 0xfb
                    offset += 1
                    row[i] = Cast.cast_value_from_buffer(sbuf, offset, fb, columns[i], cast_options)
                    offset += fb
                  elsif fb == 0xfc
                    vl = sbuf.getbyte(offset + 1) | (sbuf.getbyte(offset + 2) << 8)
                    offset += 3
                    row[i] = Cast.cast_value_from_buffer(sbuf, offset, vl, columns[i], cast_options)
                    offset += vl
                  elsif fb == 0xfd
                    vl = sbuf.getbyte(offset + 1) | (sbuf.getbyte(offset + 2) << 8) | (sbuf.getbyte(offset + 3) << 16)
                    offset += 4
                    row[i] = Cast.cast_value_from_buffer(sbuf, offset, vl, columns[i], cast_options)
                    offset += vl
                  elsif fb == 0xfe
                    vl = Protocol.read_uint64(sbuf, offset + 1)
                    offset += 9
                    row[i] = Cast.cast_value_from_buffer(sbuf, offset, vl, columns[i], cast_options)
                    offset += vl
                  end
                  i += 1
                end
                rows << row
              end
            elsif flatten
              # No-cast fast path: extract values as encoded strings directly.
              # Avoids calling into Cast module entirely.
              i = 0
              while i < column_count
                fb = sbuf.getbyte(offset)
                if fb == 0xfb
                  rows << nil
                  offset += 1
                elsif fb < 0xfb
                  offset += 1
                  val = sbuf.byteslice(offset, fb)
                  ce = col_encodings[i]
                  val.force_encoding(ce) if ce
                  rows << val
                  offset += fb
                elsif fb == 0xfc
                  vl = sbuf.getbyte(offset + 1) | (sbuf.getbyte(offset + 2) << 8)
                  offset += 3
                  val = sbuf.byteslice(offset, vl)
                  ce = col_encodings[i]
                  val.force_encoding(ce) if ce
                  rows << val
                  offset += vl
                elsif fb == 0xfd
                  vl = sbuf.getbyte(offset + 1) | (sbuf.getbyte(offset + 2) << 8) | (sbuf.getbyte(offset + 3) << 16)
                  offset += 4
                  val = sbuf.byteslice(offset, vl)
                  ce = col_encodings[i]
                  val.force_encoding(ce) if ce
                  rows << val
                  offset += vl
                elsif fb == 0xfe
                  vl = Protocol.read_uint64(sbuf, offset + 1)
                  offset += 9
                  val = sbuf.byteslice(offset, vl)
                  ce = col_encodings[i]
                  val.force_encoding(ce) if ce
                  rows << val
                  offset += vl
                end
                i += 1
              end
            else
              row = Array.new(column_count)
              i = 0
              while i < column_count
                fb = sbuf.getbyte(offset)
                if fb == 0xfb
                  row[i] = nil
                  offset += 1
                elsif fb < 0xfb
                  offset += 1
                  val = sbuf.byteslice(offset, fb)
                  ce = col_encodings[i]
                  val.force_encoding(ce) if ce
                  row[i] = val
                  offset += fb
                elsif fb == 0xfc
                  vl = sbuf.getbyte(offset + 1) | (sbuf.getbyte(offset + 2) << 8)
                  offset += 3
                  val = sbuf.byteslice(offset, vl)
                  ce = col_encodings[i]
                  val.force_encoding(ce) if ce
                  row[i] = val
                  offset += vl
                elsif fb == 0xfd
                  vl = sbuf.getbyte(offset + 1) | (sbuf.getbyte(offset + 2) << 8) | (sbuf.getbyte(offset + 3) << 16)
                  offset += 4
                  val = sbuf.byteslice(offset, vl)
                  ce = col_encodings[i]
                  val.force_encoding(ce) if ce
                  row[i] = val
                  offset += vl
                elsif fb == 0xfe
                  vl = Protocol.read_uint64(sbuf, offset + 1)
                  offset += 9
                  val = sbuf.byteslice(offset, vl)
                  ce = col_encodings[i]
                  val.force_encoding(ce) if ce
                  row[i] = val
                  offset += vl
                end
                i += 1
              end
              rows << row
            end
          end
        rescue CastError
          # Cast errors leave the connection in a dirty state (mid-result-set).
          # Subsequent operations will fail.
          @connection_state = :dirty
          raise
        rescue Error
          # Protocol-level errors: re-raise as-is
          raise
        rescue StandardError
          # Other exceptions during row reading also leave the connection dirty.
          @connection_state = :dirty
          raise
        end

        result = Result.new
        result.instance_variable_set(:@fields, column_names)
        result.instance_variable_set(:@rows, rows)
        result.instance_variable_set(:@query_time, query_time)
        result.instance_variable_set(:@affected_rows, nil)
        result.instance_variable_set(:@last_insert_id, nil)
        result
      end
    end

    def drain_result_set
      data = read_full_packet

      case data.getbyte(0)
      when Protocol::PACKET_OK
        ok = Protocol.parse_ok_packet(data, @capabilities)
        apply_ok_packet(ok)
        return

      when Protocol::PACKET_ERR
        err = Protocol.parse_err_packet(data, @capabilities)
        raise_protocol_error(err)
      end

      # It's a result set header
      result_info = Protocol.parse_result_packet(data)
      column_count = result_info[:column_count]

      # Skip column definitions
      column_count.times { read_full_packet }

      # Skip EOF after columns if needed
      read_full_packet unless @capabilities & Protocol::CAPABILITIES_DEPRECATE_EOF != 0

      # Skip rows until EOF/OK
      loop do
        row_data = read_full_packet
        if row_data.getbyte(0) == Protocol::PACKET_EOF && row_data.bytesize < 9
          if @capabilities & Protocol::CAPABILITIES_DEPRECATE_EOF != 0
            ok = Protocol.parse_ok_packet(row_data, @capabilities)
            apply_ok_packet(ok)
          else
            eof = Protocol.parse_eof_packet(row_data, @capabilities)
            @server_status = eof[:status_flags]
          end
          break
        elsif row_data.getbyte(0) == Protocol::PACKET_ERR
          err = Protocol.parse_err_packet(row_data, @capabilities)
          raise_protocol_error(err)
        end
      end
    end

    # Reusable cast options hash to avoid allocation per query.
    # Populated in-place by load_cast_options.
    CAST_OPTIONS_KEYS = %i[cast cast_booleans cast_decimals_to_bigdecimals database_local_time
                           flatten_rows].freeze

    def load_cast_options
      flags = @query_flags
      @_cast_options ||= {}
      opts = @_cast_options
      opts[:cast] = (flags & QUERY_FLAGS_CAST) != 0
      opts[:cast_booleans] = (flags & QUERY_FLAGS_CAST_BOOLEANS) != 0
      opts[:cast_decimals_to_bigdecimals] = (flags & QUERY_FLAGS_CAST_ALL_DECIMALS_TO_BIGDECIMALS) != 0
      opts[:database_local_time] = (flags & QUERY_FLAGS_LOCAL_TIMEZONE) != 0
      opts[:flatten_rows] = (flags & QUERY_FLAGS_FLATTEN_ROWS) != 0
      opts
    end
  end
end
