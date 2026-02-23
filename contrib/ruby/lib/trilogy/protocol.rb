# frozen_string_literal: true

require 'openssl'

class Trilogy
  module Protocol
    MAX_PACKET_LEN = (1 << 24) - 1 # 16MB - 1 = 16777215
    DEFAULT_BUF_SIZE = 32_768

    # MySQL command bytes
    CMD_QUIT       = 0x01
    CMD_CHANGE_DB  = 0x02
    CMD_QUERY      = 0x03
    CMD_PING       = 0x0e
    CMD_SET_OPTION = 0x1b

    # Packet type markers
    PACKET_OK              = 0x00
    PACKET_AUTH_MORE_DATA  = 0x01
    PACKET_EOF             = 0xfe
    PACKET_ERR             = 0xff

    SCRAMBLE_LEN = 20

    # Capabilities
    CAPABILITIES_NONE                          = 0
    CAPABILITIES_LONG_PASSWORD                 = 0x00000001
    CAPABILITIES_FOUND_ROWS                    = 0x00000002
    CAPABILITIES_LONG_FLAG                     = 0x00000004
    CAPABILITIES_CONNECT_WITH_DB               = 0x00000008
    CAPABILITIES_NO_SCHEMA                     = 0x00000010
    CAPABILITIES_COMPRESS                      = 0x00000020
    CAPABILITIES_ODBC                          = 0x00000040
    CAPABILITIES_LOCAL_FILES                   = 0x00000080
    CAPABILITIES_IGNORE_SPACE                  = 0x00000100
    CAPABILITIES_PROTOCOL_41                   = 0x00000200
    CAPABILITIES_INTERACTIVE                   = 0x00000400
    CAPABILITIES_SSL                           = 0x00000800
    CAPABILITIES_TRANSACTIONS                  = 0x00002000
    CAPABILITIES_RESERVED                      = 0x00004000
    CAPABILITIES_SECURE_CONNECTION             = 0x00008000
    CAPABILITIES_MULTI_STATEMENTS              = 0x00010000
    CAPABILITIES_MULTI_RESULTS                 = 0x00020000
    CAPABILITIES_PS_MULTI_RESULTS              = 0x00040000
    CAPABILITIES_PLUGIN_AUTH                   = 0x00080000
    CAPABILITIES_CONNECT_ATTRS                 = 0x00100000
    CAPABILITIES_PLUGIN_AUTH_LENENC_CLIENT_DATA = 0x00200000
    CAPABILITIES_CAN_HANDLE_EXPIRED_PASSWORDS  = 0x00400000
    CAPABILITIES_SESSION_TRACK                 = 0x00800000
    CAPABILITIES_DEPRECATE_EOF                 = 0x01000000

    CAPABILITIES_CLIENT = (
      CAPABILITIES_PROTOCOL_41 |
      CAPABILITIES_SECURE_CONNECTION |
      CAPABILITIES_DEPRECATE_EOF |
      CAPABILITIES_SESSION_TRACK |
      CAPABILITIES_PLUGIN_AUTH |
      CAPABILITIES_TRANSACTIONS
    )

    # Server status flags
    SERVER_STATUS_IN_TRANS = 0x0001
    SERVER_STATUS_AUTOCOMMIT              = 0x0002
    SERVER_STATUS_MORE_RESULTS_EXISTS     = 0x0008
    SERVER_STATUS_NO_GOOD_INDEX_USED      = 0x0010
    SERVER_STATUS_NO_INDEX_USED           = 0x0020
    SERVER_STATUS_CURSOR_EXISTS           = 0x0040
    SERVER_STATUS_LAST_ROW_SENT           = 0x0080
    SERVER_STATUS_DB_DROPPED              = 0x0100
    SERVER_STATUS_NO_BACKSLASH_ESCAPES    = 0x0200
    SERVER_STATUS_METADATA_CHANGED        = 0x0400
    SERVER_STATUS_QUERY_WAS_SLOW          = 0x0800
    SERVER_STATUS_PS_OUT_PARAMS           = 0x1000
    SERVER_STATUS_STATUS_IN_TRANS_READONLY = 0x2000
    SERVER_STATUS_SESSION_STATE_CHANGED = 0x4000

    # Column types
    TYPE_DECIMAL     = 0x00
    TYPE_TINY        = 0x01
    TYPE_SHORT       = 0x02
    TYPE_LONG        = 0x03
    TYPE_FLOAT       = 0x04
    TYPE_DOUBLE      = 0x05
    TYPE_NULL        = 0x06
    TYPE_TIMESTAMP   = 0x07
    TYPE_LONGLONG    = 0x08
    TYPE_INT24       = 0x09
    TYPE_DATE        = 0x0a
    TYPE_TIME        = 0x0b
    TYPE_DATETIME    = 0x0c
    TYPE_YEAR        = 0x0d
    TYPE_VARCHAR     = 0x0f
    TYPE_BIT         = 0x10
    TYPE_VECTOR      = 0xf2
    TYPE_JSON        = 0xf5
    TYPE_NEWDECIMAL  = 0xf6
    TYPE_ENUM        = 0xf7
    TYPE_SET         = 0xf8
    TYPE_TINY_BLOB   = 0xf9
    TYPE_MEDIUM_BLOB = 0xfa
    TYPE_LONG_BLOB   = 0xfb
    TYPE_BLOB        = 0xfc
    TYPE_VAR_STRING  = 0xfd
    TYPE_STRING      = 0xfe
    TYPE_GEOMETRY    = 0xff

    # Column flags
    COLUMN_FLAG_NONE            = 0x0
    COLUMN_FLAG_NOT_NULL        = 0x1
    COLUMN_FLAG_PRI_KEY         = 0x2
    COLUMN_FLAG_UNIQUE_KEY      = 0x4
    COLUMN_FLAG_MULTIPLE_KEY    = 0x8
    COLUMN_FLAG_BLOB            = 0x10
    COLUMN_FLAG_UNSIGNED        = 0x20
    COLUMN_FLAG_ZEROFILL        = 0x40
    COLUMN_FLAG_BINARY          = 0x80
    COLUMN_FLAG_ENUM            = 0x100
    COLUMN_FLAG_AUTO_INCREMENT  = 0x200
    COLUMN_FLAG_TIMESTAMP       = 0x400
    COLUMN_FLAG_SET             = 0x800
    COLUMN_FLAG_NO_DEFAULT_VALUE = 0x1000
    COLUMN_FLAG_ON_UPDATE_NOW   = 0x2000
    COLUMN_FLAG_IN_PART_FUNC    = 0x80000

    # Session tracking types
    SESSION_TRACK_SYSTEM_VARIABLES             = 0x00
    SESSION_TRACK_SCHEMA                       = 0x01
    SESSION_TRACK_STATE_CHANGE                 = 0x02
    SESSION_TRACK_GTIDS                        = 0x03
    SESSION_TRACK_TRANSACTION_CHARACTERISTICS  = 0x04
    SESSION_TRACK_TRANSACTION_STATE            = 0x05

    # Set server option values
    SET_SERVER_MULTI_STATEMENTS_ON  = 0x00
    SET_SERVER_MULTI_STATEMENTS_OFF = 0x01

    # CACHING_SHA2 constants
    CACHING_SHA2_REQUEST_PUBLIC_KEY = 2
    FAST_AUTH_OK   = 3
    FAST_AUTH_FAIL = 4

    MAX_LAST_GTID_LEN = 57

    module_function

    # -----------------------------------------------------------------------
    # Binary reader helpers
    # -----------------------------------------------------------------------

    def read_uint8(data, offset)
      data.getbyte(offset)
    end

    def read_uint16(data, offset)
      data[offset, 2].unpack1('v')
    end

    def read_uint24(data, offset)
      b = data[offset, 3]
      b.getbyte(0) | (b.getbyte(1) << 8) | (b.getbyte(2) << 16)
    end

    def read_uint32(data, offset)
      data[offset, 4].unpack1('V')
    end

    def read_uint64(data, offset)
      data[offset, 8].unpack1('Q<')
    end

    def read_lenenc_int(data, offset)
      first = data.getbyte(offset)
      case first
      when nil
        raise ProtocolError, 'Truncated packet'
      when 0xfb
        [nil, offset + 1] # NULL
      when 0xfc
        [read_uint16(data, offset + 1), offset + 3]
      when 0xfd
        [read_uint24(data, offset + 1), offset + 4]
      when 0xfe
        [read_uint64(data, offset + 1), offset + 9]
      else
        [first, offset + 1]
      end
    end

    # Read a length-encoded integer, returning only the value (no offset).
    # For use when offset tracking is not needed.
    def read_lenenc_int_single(data, offset)
      first = data.getbyte(offset)
      case first
      when nil then raise ProtocolError, 'Truncated packet'
      when 0xfb then nil
      when 0xfc then read_uint16(data, offset + 1)
      when 0xfd then read_uint24(data, offset + 1)
      when 0xfe then read_uint64(data, offset + 1)
      else first
      end
    end

    def read_lenenc_string(data, offset)
      len, offset = read_lenenc_int(data, offset)
      return nil, offset if len.nil?

      str = data.byteslice(offset, len)
      [str, offset + len]
    end

    def read_null_terminated_string(data, offset)
      null_pos = data.index("\0".b, offset)
      raise ProtocolError, 'Missing null terminator' unless null_pos

      str = data.byteslice(offset, null_pos - offset)
      [str, null_pos + 1]
    end

    # -----------------------------------------------------------------------
    # Binary writer helpers
    # -----------------------------------------------------------------------

    def write_uint8(val)
      [val].pack('C')
    end

    def write_uint16(val)
      [val].pack('v')
    end

    def write_uint24(val)
      [val & 0xff, (val >> 8) & 0xff, (val >> 16) & 0xff].pack('CCC')
    end

    def write_uint32(val)
      [val].pack('V')
    end

    def write_uint64(val)
      [val].pack('Q<')
    end

    def write_lenenc_int(val)
      if val < 251
        write_uint8(val)
      elsif val < (1 << 16)
        "\xfc".b + write_uint16(val)
      elsif val < (1 << 24)
        "\xfd".b + write_uint24(val)
      else
        "\xfe".b + write_uint64(val)
      end
    end

    def write_lenenc_string(str)
      write_lenenc_int(str.bytesize) + str.b
    end

    def write_null_terminated_string(str)
      str.b + "\0".b
    end

    # -----------------------------------------------------------------------
    # Packet framing
    # -----------------------------------------------------------------------

    def build_packet(payload, sequence_number)
      packets = String.new(encoding: ::Encoding::BINARY)
      offset = 0
      total = payload.bytesize

      loop do
        chunk_size = [total - offset, MAX_PACKET_LEN].min
        chunk = payload.byteslice(offset, chunk_size)
        header = write_uint24(chunk_size) + write_uint8(sequence_number & 0xff)
        packets << header << chunk
        sequence_number += 1
        offset += chunk_size
        # If the last chunk was exactly MAX_PACKET_LEN, we need to send an empty packet
        if chunk_size == MAX_PACKET_LEN && offset == total
          packets << write_uint24(0) << write_uint8(sequence_number & 0xff)
          sequence_number += 1
        end
        break if offset >= total && chunk_size < MAX_PACKET_LEN
        break if offset >= total
      end

      [packets, sequence_number]
    end

    # -----------------------------------------------------------------------
    # Authentication scrambles
    # -----------------------------------------------------------------------

    def scramble_native_password(password, scramble)
      return ''.b if password.nil? || password.empty?

      hash1 = OpenSSL::Digest::SHA1.digest(password)
      hash2 = OpenSSL::Digest::SHA1.digest(hash1)
      hash3 = OpenSSL::Digest::SHA1.digest(scramble[0, SCRAMBLE_LEN] + hash2)

      result = String.new(capacity: hash3.bytesize, encoding: ::Encoding::BINARY)
      hash3.bytesize.times do |i|
        result << (hash3.getbyte(i) ^ hash1.getbyte(i))
      end
      result
    end

    def scramble_sha2_password(password, scramble)
      return ''.b if password.nil? || password.empty?

      hash1 = OpenSSL::Digest::SHA256.digest(password)
      hash2 = OpenSSL::Digest::SHA256.digest(hash1)
      hash3 = OpenSSL::Digest::SHA256.digest(hash2 + scramble[0, SCRAMBLE_LEN])

      result = String.new(capacity: hash1.bytesize, encoding: ::Encoding::BINARY)
      hash1.bytesize.times do |i|
        result << (hash1.getbyte(i) ^ hash3.getbyte(i))
      end
      result
    end

    # -----------------------------------------------------------------------
    # Packet building
    # -----------------------------------------------------------------------

    def build_auth_packet(user, password, database, client_encoding, auth_plugin, scramble, flags)
      capabilities = flags | CAPABILITIES_CLIENT
      capabilities |= CAPABILITIES_CONNECT_WITH_DB if database

      payload = String.new(encoding: ::Encoding::BINARY)
      payload << write_uint32(capabilities)
      payload << write_uint32(MAX_PACKET_LEN)
      payload << write_uint8(client_encoding)
      payload << ("\0".b * 23)
      payload << write_null_terminated_string(user || 'root')

      auth_response = compute_auth_response(password, auth_plugin, scramble)

      payload << write_uint8(auth_response.bytesize)
      payload << auth_response unless auth_response.empty?

      payload << write_null_terminated_string(database) if database

      if capabilities & CAPABILITIES_PLUGIN_AUTH != 0
        actual_plugin = if password && !password.empty? && auth_plugin != 'caching_sha2_password'
                          'mysql_native_password'
                        else
                          auth_plugin || 'mysql_native_password'
                        end
        payload << write_null_terminated_string(actual_plugin)
      end

      payload
    end

    def compute_auth_response(password, auth_plugin, scramble)
      if password && !password.empty?
        if auth_plugin == 'caching_sha2_password'
          scramble_sha2_password(password, scramble)
        else
          scramble_native_password(password, scramble)
        end
      else
        ''.b
      end
    end

    def build_ssl_request_packet(flags, client_encoding)
      capabilities = flags | CAPABILITIES_CLIENT | CAPABILITIES_SSL

      payload = String.new(encoding: ::Encoding::BINARY)
      payload << write_uint32(capabilities)
      payload << write_uint32(MAX_PACKET_LEN)
      payload << write_uint8(client_encoding)
      payload << ("\0".b * 23)
      payload
    end

    def build_auth_switch_response(password, auth_plugin, scramble, enable_cleartext_plugin)
      if password && !password.empty?
        if auth_plugin == 'mysql_clear_password'
          raise Trilogy::AuthPluginError, 'TRILOGY_AUTH_PLUGIN_ERROR' unless enable_cleartext_plugin

          password.b

        elsif auth_plugin == 'caching_sha2_password'
          scramble_sha2_password(password, scramble)
        elsif auth_plugin == 'mysql_native_password'
          scramble_native_password(password, scramble)
        else
          raise Trilogy::AuthPluginError, 'TRILOGY_AUTH_PLUGIN_ERROR'
        end
      else
        ''.b
      end
    end

    def build_query_packet(sql)
      result = String.new(capacity: 1 + sql.bytesize, encoding: ::Encoding::BINARY)
      result << CMD_QUERY
      result << sql
      result
    end

    def build_ping_packet
      write_uint8(CMD_PING)
    end

    def build_quit_packet
      write_uint8(CMD_QUIT)
    end

    def build_change_db_packet(name)
      write_uint8(CMD_CHANGE_DB) + name.b
    end

    def build_set_option_packet(option)
      write_uint8(CMD_SET_OPTION) + write_uint16(option)
    end

    def build_clear_password_packet(password)
      if password && !password.empty?
        password.b + "\0".b
      else
        "\0".b
      end
    end

    # -----------------------------------------------------------------------
    # Packet parsing
    # -----------------------------------------------------------------------

    def parse_handshake(data)
      offset = 0
      proto_version = read_uint8(data, offset)
      offset += 1

      raise ProtocolError, "Unsupported protocol version: #{proto_version}" unless proto_version == 10

      server_version, offset = read_null_terminated_string(data, offset)
      conn_id = read_uint32(data, offset)
      offset += 4

      scramble = data.byteslice(offset, 8)
      offset += 8

      # filler
      filler = read_uint8(data, offset)
      offset += 1
      raise ProtocolError, 'Invalid handshake filler' unless filler == 0

      # lower 2 bytes of capabilities
      caps_low = read_uint16(data, offset)
      offset += 2
      capabilities = caps_low

      raise ProtocolError, "Server doesn't support Protocol 4.1" unless capabilities & CAPABILITIES_PROTOCOL_41 != 0

      server_charset = read_uint8(data, offset)
      offset += 1
      server_status = read_uint16(data, offset)
      offset += 2

      # upper 2 bytes of capabilities
      caps_high = read_uint16(data, offset)
      offset += 2
      capabilities |= (caps_high << 16)

      auth_data_len = read_uint8(data, offset)
      offset += 1

      # reserved 10 bytes
      offset += 10

      unless capabilities & CAPABILITIES_SECURE_CONNECTION != 0 && auth_data_len > 8
        raise ProtocolError, 'Only 4.1+ protocol with secure connection is supported'
      end
      raise ProtocolError, 'Invalid auth_data_len' unless auth_data_len == SCRAMBLE_LEN + 1

      remaining = auth_data_len - 8
      scramble += data.byteslice(offset, remaining)
      offset += remaining

      auth_plugin = nil
      auth_plugin, = read_null_terminated_string(data, offset) if capabilities & CAPABILITIES_PLUGIN_AUTH != 0

      {
        proto_version: proto_version,
        server_version: server_version,
        conn_id: conn_id,
        scramble: scramble,
        capabilities: capabilities,
        server_charset: server_charset,
        server_status: server_status,
        auth_plugin: auth_plugin
      }
    end

    def parse_ok_packet(data, capabilities)
      offset = 1 # skip packet type byte

      affected_rows, offset = read_lenenc_int(data, offset)
      last_insert_id, offset = read_lenenc_int(data, offset)

      status_flags = 0
      warning_count = 0
      last_gtid = nil

      if capabilities & CAPABILITIES_PROTOCOL_41 != 0
        status_flags = read_uint16(data, offset)
        offset += 2
        warning_count = read_uint16(data, offset)
        offset += 2
      end

      if capabilities & CAPABILITIES_SESSION_TRACK != 0 && offset < data.bytesize
        # session status (lenenc string)
        _session_status, offset = read_lenenc_string(data, offset)

        if status_flags & SERVER_STATUS_SESSION_STATE_CHANGED != 0 && offset < data.bytesize
          state_changes_data, = read_lenenc_string(data, offset)

          if state_changes_data
            state_offset = 0
            while state_offset < state_changes_data.bytesize
              type = read_uint8(state_changes_data, state_offset)
              state_offset += 1
              state_info, state_offset = read_lenenc_string(state_changes_data, state_offset)

              next unless type == SESSION_TRACK_GTIDS && state_info

              gtid_offset = 1 # skip type tag
              gtid_val, _gtid_offset = read_lenenc_string(state_info, gtid_offset)
              last_gtid = gtid_val if gtid_val && gtid_val.bytesize <= MAX_LAST_GTID_LEN
            end
          end
        end
      end

      {
        affected_rows: affected_rows,
        last_insert_id: last_insert_id,
        status_flags: status_flags,
        warning_count: warning_count,
        last_gtid: last_gtid
      }
    end

    def parse_err_packet(data, capabilities)
      offset = 1 # skip 0xff
      error_code = read_uint16(data, offset)
      offset += 2

      if capabilities & CAPABILITIES_PROTOCOL_41 != 0
        # sql_state_marker (1 byte) + sql_state (5 bytes)
        offset += 6
      end

      error_message = data.byteslice(offset, data.bytesize - offset)

      {
        error_code: error_code,
        error_message: error_message
      }
    end

    def parse_eof_packet(data, capabilities)
      offset = 1 # skip 0xfe
      warning_count = 0
      status_flags = 0

      if capabilities & CAPABILITIES_PROTOCOL_41 != 0
        warning_count = read_uint16(data, offset)
        offset += 2
        status_flags = read_uint16(data, offset)
        offset + 2
      end

      {
        warning_count: warning_count,
        status_flags: status_flags
      }
    end

    def parse_result_packet(data)
      column_count, _offset = read_lenenc_int(data, 0)
      { column_count: column_count }
    end

    def parse_column_packet(data)
      offset = 0

      _catalog, offset = read_lenenc_string(data, offset)
      _schema, offset = read_lenenc_string(data, offset)
      _table, offset = read_lenenc_string(data, offset)
      _original_table, offset = read_lenenc_string(data, offset)
      name, offset = read_lenenc_string(data, offset)
      _original_name, offset = read_lenenc_string(data, offset)

      # skip fixed length field
      _fixed_len, offset = read_lenenc_int(data, offset)

      charset = read_uint16(data, offset)
      offset += 2
      len = read_uint32(data, offset)
      offset += 4
      type = read_uint8(data, offset)
      offset += 1
      flags = read_uint16(data, offset)
      offset += 2
      decimals = read_uint8(data, offset)

      # Return as Array for fast index-based access (matches Cast::COL_* indices).
      [name, charset, len, type, flags, decimals]
    end

    # Parse column packet directly from a buffer at a given base offset.
    # Minimizes allocations by skipping unneeded fields and avoiding multi-return arrays.
    # Only extracts name (as byteslice) and the numeric metadata fields.
    def parse_column_packet_inline(data, base)
      offset = base

      # Skip catalog, schema, table, original_table (read_lenenc_string without creating substrings)
      4.times do
        first = data.getbyte(offset)
        if first < 0xfb
          offset += 1 + first
        elsif first == 0xfc
          len = data.getbyte(offset + 1) | (data.getbyte(offset + 2) << 8)
          offset += 3 + len
        elsif first == 0xfd
          len = data.getbyte(offset + 1) | (data.getbyte(offset + 2) << 8) | (data.getbyte(offset + 3) << 16)
          offset += 4 + len
        elsif first == 0xfe
          len = read_uint64(data, offset + 1)
          offset += 9 + len
        else
          offset += 1 # NULL (0xfb)
        end
      end

      # Read name (we need this one)
      name_first = data.getbyte(offset)
      if name_first < 0xfb
        name_len = name_first
        offset += 1
      elsif name_first == 0xfc
        name_len = data.getbyte(offset + 1) | (data.getbyte(offset + 2) << 8)
        offset += 3
      elsif name_first == 0xfd
        name_len = data.getbyte(offset + 1) | (data.getbyte(offset + 2) << 8) | (data.getbyte(offset + 3) << 16)
        offset += 4
      else
        name_len = 0
        offset += 1
      end
      name = data.byteslice(offset, name_len)
      offset += name_len

      # Skip original_name
      orig_first = data.getbyte(offset)
      if orig_first < 0xfb
        offset += 1 + orig_first
      elsif orig_first == 0xfc
        len = data.getbyte(offset + 1) | (data.getbyte(offset + 2) << 8)
        offset += 3 + len
      elsif orig_first == 0xfd
        len = data.getbyte(offset + 1) | (data.getbyte(offset + 2) << 8) | (data.getbyte(offset + 3) << 16)
        offset += 4 + len
      elsif orig_first == 0xfe
        len = read_uint64(data, offset + 1)
        offset += 9 + len
      else
        offset += 1
      end

      # Skip fixed length field (lenenc int)
      fl_first = data.getbyte(offset)
      offset += if fl_first < 0xfb
                  1
                elsif fl_first == 0xfc
                  3
                elsif fl_first == 0xfd
                  4
                elsif fl_first == 0xfe
                  9
                else
                  1
                end

      # Read numeric metadata using getbyte (no substring allocation)
      charset = data.getbyte(offset) | (data.getbyte(offset + 1) << 8)
      offset += 2
      len = data.getbyte(offset) | (data.getbyte(offset + 1) << 8) | (data.getbyte(offset + 2) << 16) | (data.getbyte(offset + 3) << 24)
      offset += 4
      type = data.getbyte(offset)
      offset += 1
      flags = data.getbyte(offset) | (data.getbyte(offset + 1) << 8)
      offset += 2
      decimals = data.getbyte(offset)

      # Return as Array for fast index-based access (matches Cast::COL_* indices).
      # [name, charset, len, type, flags, decimals]
      [name, charset, len, type, flags, decimals]
    end

    def parse_row_packet(data, column_count)
      offset = 0
      values = Array.new(column_count)

      column_count.times do |i|
        first_byte = data.getbyte(offset)
        if first_byte == 0xfb
          values[i] = nil
          offset += 1
        else
          str, offset = read_lenenc_string(data, offset)
          values[i] = str
        end
      end

      values
    end

    # Parse an integer directly from buffer bytes without creating a substring.
    # Returns a Ruby Integer.
    def parse_int_from_buffer(data, offset, len)
      return 0 if len == 0

      negative = data.getbyte(offset) == 0x2d # '-'
      start = negative ? offset + 1 : offset
      result = 0
      i = start
      stop = offset + len
      while i < stop
        result = result * 10 + (data.getbyte(i) - 0x30)
        i += 1
      end
      negative ? -result : result
    end

    def parse_auth_switch_request(data, capabilities)
      offset = 1 # skip 0xfe

      raise ProtocolError, 'Auth switch requires PLUGIN_AUTH' unless capabilities & CAPABILITIES_PLUGIN_AUTH != 0

      auth_plugin, offset = read_null_terminated_string(data, offset)
      scramble = data.byteslice(offset, data.bytesize - offset)
      scramble = scramble[0, 21] if scramble.bytesize > 21

      {
        auth_plugin: auth_plugin,
        scramble: scramble
      }
    end

    def encrypt_password_with_public_key(password, scramble, public_key_data)
      password_bytes = (password || '').b + "\0".b
      scramble_bytes = scramble[0, SCRAMBLE_LEN]

      # XOR password with scramble
      xored = String.new(capacity: password_bytes.bytesize, encoding: ::Encoding::BINARY)
      password_bytes.bytesize.times do |i|
        xored << (password_bytes.getbyte(i) ^ scramble_bytes.getbyte(i % scramble_bytes.bytesize))
      end

      public_key = OpenSSL::PKey::RSA.new(public_key_data)
      public_key.public_encrypt(xored, OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING)
    end
  end
end
