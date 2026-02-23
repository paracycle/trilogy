# frozen_string_literal: true

require 'bigdecimal'
require 'date'

class Trilogy
  module Cast
    # Maps MySQL charset IDs to Ruby encoding names
    # This mirrors the charset.c / cast.c encoding_for_charset mapping
    CHARSET_ENCODING_MAP = {}

    # Encoding ID -> Ruby encoding name (from the C cast.c ruby_encoding_name_map)
    ENCODING_NAMES = {
      'big5' => 'Big5',
      'latin2' => 'ISO-8859-2',
      'dec8' => nil,
      'cp850' => 'CP850',
      'latin1' => 'ISO-8859-1',
      'hp8' => nil,
      'koi8r' => 'KOI8-R',
      'swe7' => nil,
      'ascii' => 'US-ASCII',
      'ujis' => 'eucJP-ms',
      'sjis' => 'Shift_JIS',
      'cp1251' => 'Windows-1251',
      'hebrew' => 'ISO-8859-8',
      'tis620' => 'TIS-620',
      'euckr' => 'EUC-KR',
      'latin7' => 'ISO-8859-13',
      'koi8u' => 'KOI8-U',
      'gb2312' => 'GB2312',
      'greek' => 'ISO-8859-7',
      'cp1250' => 'Windows-1250',
      'gbk' => 'GBK',
      'cp1257' => 'Windows-1257',
      'latin5' => 'ISO-8859-9',
      'armscii8' => nil,
      'utf8' => 'UTF-8',
      'ucs2' => 'UTF-16BE',
      'cp866' => 'IBM866',
      'keybcs2' => nil,
      'macce' => 'macCentEuro',
      'macroman' => 'macRoman',
      'cp852' => 'CP852',
      'utf8mb4' => 'UTF-8',
      'utf16' => 'UTF-16BE',
      'cp1256' => 'Windows-1256',
      'utf32' => 'UTF-32',
      'binary' => 'ASCII-8BIT',
      'geostd8' => nil,
      'cp932' => 'Windows-31J',
      'eucjpms' => 'eucJP-ms'
    }.freeze

    # Build a charset ID -> Ruby Encoding mapping
    # Based on the C library's charset.c which maps charset IDs to encoding IDs
    # We group charset IDs by their base encoding name
    CHARSET_TO_ENCODING = begin
      map = {}

      # Helper: given a range of charset IDs sharing the same encoding name
      charset_groups = {
        'big5' => [1, 84],
        'latin2' => [2, 9, 21, 27, 77],
        'dec8' => [3, 69],
        'cp850' => [4, 80],
        'latin1' => [5, 8, 15, 31, 47, 48, 49, 94],
        'hp8' => [6, 72],
        'koi8r' => [7, 74],
        'swe7' => [10, 82],
        'ascii' => [11, 65],
        'ujis' => [12, 91],
        'sjis' => [13, 88],
        'cp1251' => [14, 23, 50, 51, 52],
        'hebrew' => [16, 71],
        'tis620' => [18, 89],
        'euckr' => [19, 85],
        'latin7' => [20, 41, 42, 79],
        'koi8u' => [22, 75],
        'gb2312' => [24, 86],
        'greek' => [25, 70],
        'cp1250' => [26, 34, 44, 66, 99],
        'gbk' => [28, 87],
        'cp1257' => [29, 58, 59],
        'latin5' => [30, 78],
        'armscii8' => [32, 64],
        'utf8' => [33, 83, *192..211, 223],
        'ucs2' => [35, 90, *128..147, 159],
        'cp866' => [36, 68],
        'keybcs2' => [37, 73],
        'macce' => [38, 43],
        'macroman' => [39, 53],
        'cp852' => [40, 81],
        'utf8mb4' => [45, 46, *224..247, 255],
        'utf16' => [54, 55, *101..120],
        'cp1256' => [57, 67],
        'utf32' => [60, 61, *160..179],
        'binary' => [63],
        'geostd8' => [92, 93],
        'cp932' => [95, 96],
        'eucjpms' => [97, 98]
      }

      charset_groups.each do |enc_name, charset_ids|
        ruby_enc_name = ENCODING_NAMES[enc_name]
        next unless ruby_enc_name

        begin
          ruby_enc = ::Encoding.find(ruby_enc_name)
          charset_ids.each { |id| map[id] = ruby_enc }
        rescue ArgumentError
          # encoding not available in this Ruby
        end
      end

      # GB18030
      [248, 249, 250].each do |id|
        map[id] = ::Encoding.find('GB18030')
      rescue ArgumentError
        # not available
      end

      map.freeze
    end

    # Column types that are integer types (can be parsed directly from buffer)
    INTEGER_TYPES = [
      Protocol::TYPE_TINY, Protocol::TYPE_SHORT, Protocol::TYPE_LONG,
      Protocol::TYPE_LONGLONG, Protocol::TYPE_INT24, Protocol::TYPE_YEAR
    ].freeze

    # Column metadata field indices (used with Array-based column info)
    COL_NAME     = 0
    COL_CHARSET  = 1
    COL_LEN      = 2
    COL_TYPE     = 3
    COL_FLAGS    = 4
    COL_DECIMALS = 5

    # Precomputed usec multipliers for fractional second digits.
    # Index = number of fractional digits, value = multiplier to get microseconds.
    USEC_MULTIPLIER = [0, 100_000, 10_000, 1000, 100, 10, 1].freeze

    module_function

    def cast_value(data, column, cast_options)
      return nil if data.nil?

      if cast_options[:cast]
        type = column[COL_TYPE]
        len = column[COL_LEN]
        decimals = column[COL_DECIMALS]

        case type
        when Protocol::TYPE_BIT
          return data.getbyte(0) == 1 if cast_options[:cast_booleans] && len == 1

        when Protocol::TYPE_TINY
          return data != '0' if cast_options[:cast_booleans] && len == 1

          return data.to_i

        when Protocol::TYPE_SHORT, Protocol::TYPE_LONG, Protocol::TYPE_LONGLONG,
             Protocol::TYPE_INT24, Protocol::TYPE_YEAR
          return data.to_i

        when Protocol::TYPE_DECIMAL, Protocol::TYPE_NEWDECIMAL
          str = data.is_a?(String) ? data : data.to_s
          return Integer(str) if decimals == 0 && !cast_options[:cast_decimals_to_bigdecimals]

          return BigDecimal(str)

        when Protocol::TYPE_FLOAT, Protocol::TYPE_DOUBLE
          str = data.is_a?(String) ? data : data.to_s
          return Float(str)

        when Protocol::TYPE_TIMESTAMP, Protocol::TYPE_DATETIME
          return cast_datetime(data, cast_options)

        when Protocol::TYPE_DATE
          return cast_date(data)

        when Protocol::TYPE_TIME
          return cast_time(data, cast_options)
        end
      end

      # Default: return as string with appropriate encoding
      str = data.is_a?(String) ? data.dup : data.to_s
      charset = column[COL_CHARSET]
      enc = CHARSET_TO_ENCODING[charset]
      str.force_encoding(enc) if enc
      str
    end

    # Cast a value directly from buffer bytes without creating a substring.
    # Handles all common types inline to avoid intermediate String allocations.
    def cast_value_from_buffer(buf, val_offset, val_len, column, cast_options)
      return nil if val_offset < 0 # NULL marker

      if cast_options[:cast]
        type = column[COL_TYPE]

        case type
        when Protocol::TYPE_TINY
          if cast_options[:cast_booleans] && column[COL_LEN] == 1
            return buf.getbyte(val_offset) != 0x30 # '0'
          end

          return Protocol.parse_int_from_buffer(buf, val_offset, val_len)

        when Protocol::TYPE_SHORT, Protocol::TYPE_LONG, Protocol::TYPE_LONGLONG,
             Protocol::TYPE_INT24, Protocol::TYPE_YEAR
          return Protocol.parse_int_from_buffer(buf, val_offset, val_len)

        when Protocol::TYPE_FLOAT, Protocol::TYPE_DOUBLE
          return Float(buf.byteslice(val_offset, val_len))

        when Protocol::TYPE_DECIMAL, Protocol::TYPE_NEWDECIMAL
          str = buf.byteslice(val_offset, val_len)
          return Integer(str) if column[COL_DECIMALS] == 0 && !cast_options[:cast_decimals_to_bigdecimals]

          return BigDecimal(str)

        when Protocol::TYPE_TIMESTAMP, Protocol::TYPE_DATETIME
          return cast_datetime_from_buffer(buf, val_offset, val_len, cast_options)

        when Protocol::TYPE_DATE
          return cast_date_from_buffer(buf, val_offset, val_len)

        when Protocol::TYPE_TIME
          return cast_time_from_buffer(buf, val_offset, val_len, cast_options)

        when Protocol::TYPE_BIT
          return buf.getbyte(val_offset) == 1 if cast_options[:cast_booleans] && column[COL_LEN] == 1
        end
      end

      # Default: return as string with appropriate encoding (single allocation)
      str = buf.byteslice(val_offset, val_len)
      enc = CHARSET_TO_ENCODING[column[COL_CHARSET]]
      str.force_encoding(enc) if enc
      str
    end

    # Parse "YYYY-MM-DD HH:MM:SS" or "YYYY-MM-DD HH:MM:SS.ffffff" directly
    # from buffer bytes without regex or substring allocation.
    # Format: exactly 19 bytes for base, optional '.' + 1-6 fractional digits.
    def cast_datetime_from_buffer(buf, off, len, cast_options)
      return nil if len < 19

      year  = _parse_digits4(buf, off)
      month = _parse_digits2(buf, off + 5)
      day   = _parse_digits2(buf, off + 8)
      hour  = _parse_digits2(buf, off + 11)
      min   = _parse_digits2(buf, off + 14)
      sec   = _parse_digits2(buf, off + 17)

      return nil if year == 0 && month == 0 && day == 0 && hour == 0 && min == 0 && sec == 0

      raise CastError, "Invalid date: #{buf.byteslice(off, len)}" if month < 1 || day < 1

      usec = 0
      if len > 20 # has fractional part after '.'
        frac_off = off + 20
        frac_len = len - 20
        frac_len = 6 if frac_len > 6
        usec = _parse_digits_n(buf, frac_off, frac_len) * USEC_MULTIPLIER[frac_len]
      end

      if cast_options[:database_local_time]
        Time.local(year, month, day, hour, min, sec, usec)
      else
        Time.utc(year, month, day, hour, min, sec, usec)
      end
    end

    # Parse "YYYY-MM-DD" from buffer bytes (exactly 10 bytes).
    def cast_date_from_buffer(buf, off, len)
      return nil if len < 10

      year  = _parse_digits4(buf, off)
      month = _parse_digits2(buf, off + 5)
      day   = _parse_digits2(buf, off + 8)

      return nil if year == 0 && month == 0 && day == 0

      raise CastError, "Invalid date: #{buf.byteslice(off, len)}" if month < 1 || day < 1

      Date.new(year, month, day)
    end

    # Parse "HH:MM:SS" or "HH:MM:SS.ffffff" from buffer bytes.
    def cast_time_from_buffer(buf, off, len, cast_options)
      return nil if len < 8

      hour = _parse_digits2(buf, off)
      min  = _parse_digits2(buf, off + 3)
      sec  = _parse_digits2(buf, off + 6)

      usec = 0
      if len > 9 # has fractional part after '.'
        frac_off = off + 9
        frac_len = len - 9
        frac_len = 6 if frac_len > 6
        usec = _parse_digits_n(buf, frac_off, frac_len) * USEC_MULTIPLIER[frac_len]
      end

      if cast_options[:database_local_time]
        Time.local(2000, 1, 1, hour, min, sec, usec)
      else
        Time.utc(2000, 1, 1, hour, min, sec, usec)
      end
    end

    # Parse exactly 2 ASCII digits from buffer into an integer.
    def _parse_digits2(buf, off)
      (buf.getbyte(off) - 48) * 10 + (buf.getbyte(off + 1) - 48)
    end

    # Parse exactly 4 ASCII digits from buffer into an integer.
    def _parse_digits4(buf, off)
      (buf.getbyte(off) - 48) * 1000 +
        (buf.getbyte(off + 1) - 48) * 100 +
        (buf.getbyte(off + 2) - 48) * 10 +
        (buf.getbyte(off + 3) - 48)
    end

    # Parse N ASCII digits (1..6) from buffer into an integer.
    def _parse_digits_n(buf, off, n)
      val = 0
      i = 0
      while i < n
        val = val * 10 + (buf.getbyte(off + i) - 48)
        i += 1
      end
      val
    end

    def cast_datetime(data, cast_options)
      str = data.is_a?(String) ? data : data.to_s
      cast_datetime_from_buffer(str, 0, str.bytesize, cast_options)
    end

    def cast_date(data)
      str = data.is_a?(String) ? data : data.to_s
      cast_date_from_buffer(str, 0, str.bytesize)
    end

    def cast_time(data, cast_options)
      str = data.is_a?(String) ? data : data.to_s
      cast_time_from_buffer(str, 0, str.bytesize, cast_options)
    end
  end
end
