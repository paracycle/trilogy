# frozen_string_literal: true

require 'socket'
require 'trilogy/version'
require 'trilogy/error'
require 'trilogy/result'
require 'trilogy/protocol'
require 'trilogy/cast'
require 'trilogy/connection'

class Trilogy
  IO_TIMEOUT_ERROR =
    if defined?(IO::TimeoutError)
      IO::TimeoutError
    else
      Class.new(StandardError)
    end
  private_constant :IO_TIMEOUT_ERROR

  # ---------------------------------------------------------------------------
  # TLS version constants
  # ---------------------------------------------------------------------------
  TLS_VERSION_10 = 1
  TLS_VERSION_11 = 2
  TLS_VERSION_12 = 3
  TLS_VERSION_13 = 4

  # ---------------------------------------------------------------------------
  # SSL mode constants
  # ---------------------------------------------------------------------------
  SSL_DISABLED          = 0
  SSL_VERIFY_IDENTITY   = 1
  SSL_VERIFY_CA         = 2
  SSL_REQUIRED_NOVERIFY = 3
  SSL_PREFERRED_NOVERIFY = 4

  # ---------------------------------------------------------------------------
  # Query flags constants
  # ---------------------------------------------------------------------------
  QUERY_FLAGS_NONE                          = 0
  QUERY_FLAGS_CAST                          = 1
  QUERY_FLAGS_CAST_BOOLEANS                 = 2
  QUERY_FLAGS_LOCAL_TIMEZONE                = 4
  QUERY_FLAGS_FLATTEN_ROWS                  = 8
  QUERY_FLAGS_CAST_ALL_DECIMALS_TO_BIGDECIMALS = 16
  QUERY_FLAGS_DEFAULT = QUERY_FLAGS_CAST

  # ---------------------------------------------------------------------------
  # Server status constants
  # ---------------------------------------------------------------------------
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

  # ---------------------------------------------------------------------------
  # Set server option constants
  # ---------------------------------------------------------------------------
  SET_SERVER_MULTI_STATEMENTS_ON  = 0x00
  SET_SERVER_MULTI_STATEMENTS_OFF = 0x01

  # ---------------------------------------------------------------------------
  # Charset constants
  # ---------------------------------------------------------------------------
  CHARSET_NONE                      = 0
  CHARSET_BIG5_CHINESE_CI           = 1
  CHARSET_LATIN2_CZECH_CS           = 2
  CHARSET_DEC8_SWEDISH_CI           = 3
  CHARSET_CP850_GENERAL_CI          = 4
  CHARSET_LATIN1_GERMAN1_CI         = 5
  CHARSET_HP8_ENGLISH_CI            = 6
  CHARSET_KOI8R_GENERAL_CI          = 7
  CHARSET_LATIN1_SWEDISH_CI         = 8
  CHARSET_LATIN2_GENERAL_CI         = 9
  CHARSET_SWE7_SWEDISH_CI           = 10
  CHARSET_ASCII_GENERAL_CI          = 11
  CHARSET_UJIS_JAPANESE_CI          = 12
  CHARSET_SJIS_JAPANESE_CI          = 13
  CHARSET_CP1251_BULGARIAN_CI       = 14
  CHARSET_LATIN1_DANISH_CI          = 15
  CHARSET_HEBREW_GENERAL_CI         = 16
  CHARSET_TIS620_THAI_CI            = 18
  CHARSET_EUCKR_KOREAN_CI           = 19
  CHARSET_LATIN7_ESTONIAN_CS        = 20
  CHARSET_LATIN2_HUNGARIAN_CI       = 21
  CHARSET_KOI8U_GENERAL_CI          = 22
  CHARSET_CP1251_UKRAINIAN_CI       = 23
  CHARSET_GB2312_CHINESE_CI         = 24
  CHARSET_GREEK_GENERAL_CI          = 25
  CHARSET_CP1250_GENERAL_CI         = 26
  CHARSET_LATIN2_CROATIAN_CI        = 27
  CHARSET_GBK_CHINESE_CI            = 28
  CHARSET_CP1257_LITHUANIAN_CI      = 29
  CHARSET_LATIN5_TURKISH_CI         = 30
  CHARSET_LATIN1_GERMAN2_CI         = 31
  CHARSET_ARMSCII8_GENERAL_CI       = 32
  CHARSET_UTF8_GENERAL_CI           = 33
  CHARSET_CP1250_CZECH_CS           = 34
  CHARSET_UCS2_GENERAL_CI           = 35
  CHARSET_CP866_GENERAL_CI          = 36
  CHARSET_KEYBCS2_GENERAL_CI        = 37
  CHARSET_MACCE_GENERAL_CI          = 38
  CHARSET_MACROMAN_GENERAL_CI       = 39
  CHARSET_CP852_GENERAL_CI          = 40
  CHARSET_LATIN7_GENERAL_CI         = 41
  CHARSET_LATIN7_GENERAL_CS         = 42
  CHARSET_MACCE_BIN                 = 43
  CHARSET_CP1250_CROATIAN_CI        = 44
  CHARSET_UTF8MB4_GENERAL_CI        = 45
  CHARSET_UTF8MB4_BIN               = 46
  CHARSET_LATIN1_BIN                = 47
  CHARSET_LATIN1_GENERAL_CI         = 48
  CHARSET_LATIN1_GENERAL_CS         = 49
  CHARSET_CP1251_BIN                = 50
  CHARSET_CP1251_GENERAL_CI         = 51
  CHARSET_CP1251_GENERAL_CS         = 52
  CHARSET_MACROMAN_BIN              = 53
  CHARSET_UTF16_GENERAL_CI          = 54
  CHARSET_UTF16_BIN                 = 55
  CHARSET_CP1256_GENERAL_CI         = 57
  CHARSET_CP1257_BIN                = 58
  CHARSET_CP1257_GENERAL_CI         = 59
  CHARSET_UTF32_GENERAL_CI          = 60
  CHARSET_UTF32_BIN                 = 61
  CHARSET_BINARY                    = 63
  CHARSET_ARMSCII8_BIN              = 64
  CHARSET_ASCII_BIN                 = 65
  CHARSET_CP1250_BIN                = 66
  CHARSET_CP1256_BIN                = 67
  CHARSET_CP866_BIN                 = 68
  CHARSET_DEC8_BIN                  = 69
  CHARSET_GREEK_BIN                 = 70
  CHARSET_HEBREW_BIN                = 71
  CHARSET_HP8_BIN                   = 72
  CHARSET_KEYBCS2_BIN               = 73
  CHARSET_KOI8R_BIN                 = 74
  CHARSET_KOI8U_BIN                 = 75
  CHARSET_LATIN2_BIN                = 77
  CHARSET_LATIN5_BIN                = 78
  CHARSET_LATIN7_BIN                = 79
  CHARSET_CP850_BIN                 = 80
  CHARSET_CP852_BIN                 = 81
  CHARSET_SWE7_BIN                  = 82
  CHARSET_UTF8_BIN                  = 83
  CHARSET_BIG5_BIN                  = 84
  CHARSET_EUCKR_BIN                 = 85
  CHARSET_GB2312_BIN                = 86
  CHARSET_GBK_BIN                   = 87
  CHARSET_SJIS_BIN                  = 88
  CHARSET_TIS620_BIN                = 89
  CHARSET_UCS2_BIN                  = 90
  CHARSET_UJIS_BIN                  = 91
  CHARSET_GEOSTD8_GENERAL_CI        = 92
  CHARSET_GEOSTD8_BIN               = 93
  CHARSET_LATIN1_SPANISH_CI         = 94
  CHARSET_CP932_JAPANESE_CI         = 95
  CHARSET_CP932_BIN                 = 96
  CHARSET_EUCJPMS_JAPANESE_CI       = 97
  CHARSET_EUCJPMS_BIN               = 98
  CHARSET_CP1250_POLISH_CI          = 99
  CHARSET_UTF16_UNICODE_CI          = 101
  CHARSET_UTF16_ICELANDIC_CI        = 102
  CHARSET_UTF16_LATVIAN_CI          = 103
  CHARSET_UTF16_ROMANIAN_CI         = 104
  CHARSET_UTF16_SLOVENIAN_CI        = 105
  CHARSET_UTF16_POLISH_CI           = 106
  CHARSET_UTF16_ESTONIAN_CI         = 107
  CHARSET_UTF16_SPANISH_CI          = 108
  CHARSET_UTF16_SWEDISH_CI          = 109
  CHARSET_UTF16_TURKISH_CI          = 110
  CHARSET_UTF16_CZECH_CI            = 111
  CHARSET_UTF16_DANISH_CI           = 112
  CHARSET_UTF16_LITHUANIAN_CI       = 113
  CHARSET_UTF16_SLOVAK_CI           = 114
  CHARSET_UTF16_SPANISH2_CI         = 115
  CHARSET_UTF16_ROMAN_CI            = 116
  CHARSET_UTF16_PERSIAN_CI          = 117
  CHARSET_UTF16_ESPERANTO_CI        = 118
  CHARSET_UTF16_HUNGARIAN_CI        = 119
  CHARSET_UTF16_SINHALA_CI          = 120
  CHARSET_UCS2_UNICODE_CI           = 128
  CHARSET_UCS2_ICELANDIC_CI         = 129
  CHARSET_UCS2_LATVIAN_CI           = 130
  CHARSET_UCS2_ROMANIAN_CI          = 131
  CHARSET_UCS2_SLOVENIAN_CI         = 132
  CHARSET_UCS2_POLISH_CI            = 133
  CHARSET_UCS2_ESTONIAN_CI          = 134
  CHARSET_UCS2_SPANISH_CI           = 135
  CHARSET_UCS2_SWEDISH_CI           = 136
  CHARSET_UCS2_TURKISH_CI           = 137
  CHARSET_UCS2_CZECH_CI             = 138
  CHARSET_UCS2_DANISH_CI            = 139
  CHARSET_UCS2_LITHUANIAN_CI        = 140
  CHARSET_UCS2_SLOVAK_CI            = 141
  CHARSET_UCS2_SPANISH2_CI          = 142
  CHARSET_UCS2_ROMAN_CI             = 143
  CHARSET_UCS2_PERSIAN_CI           = 144
  CHARSET_UCS2_ESPERANTO_CI         = 145
  CHARSET_UCS2_HUNGARIAN_CI         = 146
  CHARSET_UCS2_SINHALA_CI           = 147
  CHARSET_UCS2_GENERAL_MYSQL500_CI  = 159
  CHARSET_UTF32_UNICODE_CI          = 160
  CHARSET_UTF32_ICELANDIC_CI        = 161
  CHARSET_UTF32_LATVIAN_CI          = 162
  CHARSET_UTF32_ROMANIAN_CI         = 163
  CHARSET_UTF32_SLOVENIAN_CI        = 164
  CHARSET_UTF32_POLISH_CI           = 165
  CHARSET_UTF32_ESTONIAN_CI         = 166
  CHARSET_UTF32_SPANISH_CI          = 167
  CHARSET_UTF32_SWEDISH_CI          = 168
  CHARSET_UTF32_TURKISH_CI          = 169
  CHARSET_UTF32_CZECH_CI            = 170
  CHARSET_UTF32_DANISH_CI           = 171
  CHARSET_UTF32_LITHUANIAN_CI       = 172
  CHARSET_UTF32_SLOVAK_CI           = 173
  CHARSET_UTF32_SPANISH2_CI         = 174
  CHARSET_UTF32_ROMAN_CI            = 175
  CHARSET_UTF32_PERSIAN_CI          = 176
  CHARSET_UTF32_ESPERANTO_CI        = 177
  CHARSET_UTF32_HUNGARIAN_CI        = 178
  CHARSET_UTF32_SINHALA_CI          = 179
  CHARSET_UTF8_UNICODE_CI           = 192
  CHARSET_UTF8_ICELANDIC_CI         = 193
  CHARSET_UTF8_LATVIAN_CI           = 194
  CHARSET_UTF8_ROMANIAN_CI          = 195
  CHARSET_UTF8_SLOVENIAN_CI         = 196
  CHARSET_UTF8_POLISH_CI            = 197
  CHARSET_UTF8_ESTONIAN_CI          = 198
  CHARSET_UTF8_SPANISH_CI           = 199
  CHARSET_UTF8_SWEDISH_CI           = 200
  CHARSET_UTF8_TURKISH_CI           = 201
  CHARSET_UTF8_CZECH_CI             = 202
  CHARSET_UTF8_DANISH_CI            = 203
  CHARSET_UTF8_LITHUANIAN_CI        = 204
  CHARSET_UTF8_SLOVAK_CI            = 205
  CHARSET_UTF8_SPANISH2_CI          = 206
  CHARSET_UTF8_ROMAN_CI             = 207
  CHARSET_UTF8_PERSIAN_CI           = 208
  CHARSET_UTF8_ESPERANTO_CI         = 209
  CHARSET_UTF8_HUNGARIAN_CI         = 210
  CHARSET_UTF8_SINHALA_CI           = 211
  CHARSET_UTF8_GENERAL_MYSQL500_CI  = 223
  CHARSET_UTF8MB4_UNICODE_CI        = 224
  CHARSET_UTF8MB4_ICELANDIC_CI      = 225
  CHARSET_UTF8MB4_LATVIAN_CI        = 226
  CHARSET_UTF8MB4_ROMANIAN_CI       = 227
  CHARSET_UTF8MB4_SLOVENIAN_CI      = 228
  CHARSET_UTF8MB4_POLISH_CI         = 229
  CHARSET_UTF8MB4_ESTONIAN_CI       = 230
  CHARSET_UTF8MB4_SPANISH_CI        = 231
  CHARSET_UTF8MB4_SWEDISH_CI        = 232
  CHARSET_UTF8MB4_TURKISH_CI        = 233
  CHARSET_UTF8MB4_CZECH_CI          = 234
  CHARSET_UTF8MB4_DANISH_CI         = 235
  CHARSET_UTF8MB4_LITHUANIAN_CI     = 236
  CHARSET_UTF8MB4_SLOVAK_CI         = 237
  CHARSET_UTF8MB4_SPANISH2_CI       = 238
  CHARSET_UTF8MB4_ROMAN_CI          = 239
  CHARSET_UTF8MB4_PERSIAN_CI        = 240
  CHARSET_UTF8MB4_ESPERANTO_CI      = 241
  CHARSET_UTF8MB4_HUNGARIAN_CI      = 242
  CHARSET_UTF8MB4_SINHALA_CI        = 243
  CHARSET_UTF8MB4_GERMAN2_CI        = 244
  CHARSET_UTF8MB4_CROATIAN_CI       = 245
  CHARSET_UTF8MB4_UNICODE_520_CI    = 246
  CHARSET_UTF8MB4_VIETNAMESE_CI     = 247
  CHARSET_GB18030_CHINESE_CI        = 248
  CHARSET_GB18030_BIN_CI            = 249
  CHARSET_GB18030_UNICODE_520_CI    = 250
  CHARSET_UTF8MB4_0900_AI_CI        = 255

  # Include the pure Ruby connection implementation
  include Connection

  # Load encoding module (which depends on CHARSET_* constants being defined above)
  require 'trilogy/encoding'

  Synchronization = Module.new

  # We need to wrap all public instance methods including those from Connection module.
  # The C extension defined methods directly on the class (so `false` worked),
  # but `include Connection` makes them inherited. Use `public_instance_methods(true)`
  # minus Object's methods, or explicitly gather Connection's public methods.
  _methods_to_wrap = (Connection.public_instance_methods(false) + public_instance_methods(false)).uniq
  source = _methods_to_wrap.flat_map do |method|
    [
      "def #{method}(...)",
      'raise SynchronizationError unless @mutex.try_lock',
      'begin',
      'super',
      'ensure',
      '@mutex.unlock',
      'end',
      'end'
    ]
  end
  Synchronization.class_eval(source.join(';'), __FILE__, __LINE__)

  prepend(Synchronization)

  def initialize(options = {})
    @mutex = Mutex.new
    options[:port] = options[:port].to_i if options[:port]
    mysql_encoding = options[:encoding] || 'utf8mb4'
    encoding = Encoding.find(mysql_encoding)
    charset = Encoding.charset(mysql_encoding)
    @connection_options = options
    @connected_host = nil
    @query_flags = QUERY_FLAGS_DEFAULT

    socket = nil
    begin
      if host = options[:host]
        port = options[:port] || 3306
        connect_timeout = options[:connect_timeout] || options[:write_timeout]

        socket = TCPSocket.new(host, port, connect_timeout: connect_timeout)

        socket.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)

        if options[:keepalive_enabled]
          keepalive_idle = options[:keepalive_idle]
          keepalive_interval = options[:keepalive_interval]
          keepalive_count = options[:keepalive_count]

          socket.setsockopt(Socket::SOL_SOCKET, Socket::SO_KEEPALIVE, true)

          if keepalive_idle > 0 && defined?(Socket::TCP_KEEPIDLE)
            socket.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_KEEPIDLE, keepalive_idle)
          end
          if keepalive_interval > 0 && defined?(Socket::TCP_KEEPINTVL)
            socket.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_KEEPINTVL, keepalive_interval)
          end
          if keepalive_count > 0 && defined?(Socket::TCP_KEEPCNT)
            socket.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_KEEPCNT, keepalive_count)
          end
        end
      else
        path = options[:socket] ||= '/tmp/mysql.sock'
        socket = UNIXSocket.new(path)
      end
    rescue Errno::ETIMEDOUT, IO_TIMEOUT_ERROR => e
      raise TimeoutError, e.message
    rescue SocketError => e
      connection_str = host ? "#{host}:#{port}" : path
      raise BaseConnectionError, "unable to connect to \"#{connection_str}\": #{e.message}"
    rescue StandardError => e
      raise SyscallError.from_errno(e.errno, e.message) if e.respond_to?(:errno)

      raise
    end

    _connect(socket, encoding, charset, options)
  ensure
    # Close the original socket; our _connect method has dup'd it
    socket&.close
  end

  def connection_options
    @connection_options.dup.freeze
  end

  def in_transaction?
    (server_status & SERVER_STATUS_IN_TRANS) != 0
  end

  def server_info
    version_str = server_version

    if /\A(\d+)\.(\d+)\.(\d+)/ =~ version_str
      version_num = (::Regexp.last_match(1).to_i * 10_000) + (::Regexp.last_match(2).to_i * 100) + ::Regexp.last_match(3).to_i
    end

    { version: version_str, id: version_num }
  end

  def connected_host
    @connected_host ||= query_with_flags('select @@hostname', query_flags | QUERY_FLAGS_FLATTEN_ROWS).rows.first
  end

  def query_with_flags(sql, flags)
    old_flags = query_flags
    self.query_flags = flags

    query(sql)
  ensure
    self.query_flags = old_flags
  end
end
