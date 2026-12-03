#
# This file is part of pyasn1 software.
#
# Copyright (c) 2005-2026, Ilya Etingof <etingof@gmail.com>
# License: https://pyasn1.readthedocs.io/en/latest/license.html
#
"""Tests for frame-limited BER/DER streaming decoding.

The ``frame_limits=(B, D)`` feature lets a continuous stream of ASN.1
records be scanned with a per-record octet budget ``B`` (header included,
every wire byte counted once) and a TLV nesting budget ``D`` (the top
level counts as layer one, explicit wrapping and ANY/open-type re-decoding
follow the rules described in
:class:`pyasn1.codec.ber.decoder.StreamingDecoder`).

These tests reuse the repository's fragmentation fixture
(``NonBlockingStream`` from ``tests/codec/ber/test_decoder.py``), the
open-type fixtures and the BER/DER decoder fixtures.  They also double as
interface usage examples::

    from pyasn1 import error
    from pyasn1.codec.ber import decoder as ber

    for item in ber.StreamingDecoder(stream, frame_limits=(1024, 16)):
        if isinstance(item, error.FrameLimitError):
            print('skip frame, limit =', item.limit)  # 'bytes' or 'depth'
        elif isinstance(item, error.SubstrateUnderrunError):
            continue  # feed more data into the stream and iterate again
        else:
            handle(item)

    value, remainder = ber.decode(data, frame_limits=(1024, 16))
"""
import io
import sys
import unittest

from tests.base import BaseTestCase

from pyasn1 import error
from pyasn1.codec.ber import decoder as ber
from pyasn1.codec.der import decoder as der
from pyasn1.type import namedtype
from pyasn1.type import opentype
from pyasn1.type import tag
from pyasn1.type import univ


def integer_record(value):
    """Encode a short-form INTEGER TLV for ``value`` (0..255)."""
    return bytes((0x02, 0x01, value & 0xFF))


def tlv(tag_byte, content):
    """Build a definite-length TLV with short or long form length."""
    if len(content) < 0x80:
        return bytes((tag_byte, len(content))) + content

    length_octets = len(content).to_bytes(
        (len(content).bit_length() + 7) // 8, 'big')
    return bytes((tag_byte, 0x80 | len(length_octets))) + length_octets + content


def nested_sequence(depth, leaf=None):
    """Build ``depth`` nested SEQUENCE TLVs around an INTEGER leaf."""
    node = leaf if leaf is not None else integer_record(42)
    for _ in range(depth - 1):
        node = tlv(0x30, node)
    return node


def drain(decoder, max_steps=100000):
    """Drive a streaming decoder to completion.

    Returns ``(items, status)`` where status is ``'stop'`` or
    ``('raised', exception)``.  Underrun markers are ordinary items and
    the caller keeps calling ``next`` until the iterator stops.
    """
    iterator = iter(decoder)
    items = []

    for _ in range(max_steps):
        try:
            item = next(iterator)
        except StopIteration:
            return items, 'stop'
        except BaseException as exc:  # noqa: BLE001 - reported to assertions
            return items, ('raised', exc)

        items.append(item)

    raise AssertionError('decoder did not terminate after %d steps' % max_steps)


def terminal_items(items):
    """Drop SubstrateUnderrunError markers, keep values and FrameLimitError."""
    return [
        item for item in items
        if not isinstance(item, error.SubstrateUnderrunError)
    ]


class NonBlockingStream(io.BytesIO):
    """Toggle between ``None`` and a real read on every ``read()`` call.

    Mirrors ``RestartableDecoderTestCase.NonBlockingStream`` in
    ``tests/codec/ber/test_decoder.py`` (a non-blocking stream may return
    ``None``).
    """

    block = False

    def read(self, size=-1):
        self.block = not self.block
        if self.block:
            return None
        return io.BytesIO.read(self, size)


class ChunkedNonSeekableStream(object):
    """Non-seekable source returning at most ``chunk`` bytes per read.

    Records every requested read size so the discard chunking can be
    asserted.
    """

    def __init__(self, data, chunk=1):
        self._data = data
        self._pos = 0
        self._chunk = chunk
        self.read_sizes = []

    def read(self, size=-1):
        self.read_sizes.append(size)

        if size is None or size < 0:
            size = len(self._data) - self._pos

        count = min(size, self._chunk, len(self._data) - self._pos)
        chunk = self._data[self._pos:self._pos + count]
        self._pos += count
        return chunk

    def seekable(self):
        return False


class FrameLimitErrorTestCase(BaseTestCase):
    def test_error_carries_limit_and_is_pyasn1_error(self):
        bytes_error = error.FrameLimitError('bytes')
        depth_error = error.FrameLimitError('depth')

        assert bytes_error.limit == 'bytes'
        assert depth_error.limit == 'depth'
        assert isinstance(bytes_error, error.PyAsn1Error)
        assert isinstance(depth_error, error.PyAsn1Error)
        assert 'bytes' in str(bytes_error)
        assert 'depth' in str(depth_error)

    def test_error_with_explicit_message(self):
        exc = error.FrameLimitError('depth', 'too deep')
        assert exc.limit == 'depth'
        assert str(exc) == 'too deep'


class FrameLimitsValidationTestCase(BaseTestCase):
    def test_valid_pairs_accepted_for_ber_and_der(self):
        for frame_limits in ((1, 1), (10, 3), (1024, 16), [64, 8]):
            for codec in (ber, der):
                decoder = codec.StreamingDecoder(
                    io.BytesIO(b''), frame_limits=frame_limits)
                assert decoder._frame_limits == (
                    frame_limits[0], frame_limits[1])

    def test_invalid_pairs_raise_value_error(self):
        bad_limits = [
            (0, 1), (1, 0), (-1, 1), (1, -2),
            (True, 1), (1, False), (True, True),
            (1.0, 2), (1, 2.0), (1.5, 2.5),
            (1,), (1, 2, 3), ('1', 2), (1, '2'),
            2, (), [], 'ab', b'\x01\x02',
        ]

        for bad in bad_limits:
            for codec in (ber, der):
                try:
                    codec.StreamingDecoder(
                        io.BytesIO(b'\x02\x01\x01'), frame_limits=bad)
                except ValueError:
                    pass
                else:
                    raise AssertionError(
                        'ValueError expected for frame_limits=%r on %s'
                        % (bad, codec.__name__))

                try:
                    codec.decode(
                        b'\x02\x01\x01', frame_limits=bad)
                except ValueError:
                    pass
                else:
                    raise AssertionError(
                        'decode() ValueError expected for frame_limits=%r '
                        'on %s' % (bad, codec.__name__))

    def test_omitted_limits_keeps_legacy_path(self):
        # No frame_limits at all: the legacy streaming iterator still works.
        for codec in (ber, der):
            items = list(codec.StreamingDecoder(
                io.BytesIO(integer_record(1) + integer_record(2))))
            assert [int(item) for item in items] == [1, 2]

            value, tail = codec.decode(integer_record(1) + integer_record(2))
            assert int(value) == 1
            assert tail == integer_record(2)

    def test_forbidden_legacy_options_raise_value_error(self):
        data = integer_record(1)

        forbidden = {
            'substrateFun': lambda *args: None,
            'tagMap': ber.TAG_MAP,
            'typeMap': ber.TYPE_MAP,
        }

        for option_name, option_value in forbidden.items():
            for codec in (ber, der):
                kwargs = {option_name: option_value}

                try:
                    codec.StreamingDecoder(
                        io.BytesIO(data), frame_limits=(16, 4), **kwargs)
                except ValueError:
                    pass
                else:
                    raise AssertionError(
                        'StreamingDecoder accepted %s with frame_limits'
                        % option_name)

                try:
                    codec.decode(data, frame_limits=(16, 4), **kwargs)
                except ValueError:
                    pass
                else:
                    raise AssertionError(
                        'decode() accepted %s with frame_limits'
                        % option_name)


class FramedByteLimitTestCase(BaseTestCase):
    def test_records_within_budget_decode(self):
        data = integer_record(1) + integer_record(2) + integer_record(3)

        for codec in (ber, der):
            items = list(codec.StreamingDecoder(
                io.BytesIO(data), frame_limits=(16, 4)))
            assert [int(item) for item in items] == [1, 2, 3], codec.__name__

    def test_oversized_middle_record_is_skipped_and_stream_stays_aligned(self):
        # Middle frame is a definite-length SEQUENCE of two INTEGERs,
        # 8 bytes total including its 2-byte header; B=7 rejects it.
        oversized = tlv(0x30, integer_record(1) + integer_record(2))
        assert len(oversized) == 8

        data = integer_record(1) + oversized + integer_record(9)

        for codec in (ber, der):
            items, status = drain(codec.StreamingDecoder(
                io.BytesIO(data), frame_limits=(7, 8)))
            assert status == 'stop', (codec.__name__, status)

            terminal = terminal_items(items)
            assert len(terminal) == 3, terminal
            first, rejection, last = terminal

            assert int(first) == 1
            assert isinstance(rejection, error.FrameLimitError)
            assert rejection.limit == 'bytes'
            assert int(last) == 9, codec.__name__

    def test_oversized_first_record_raised_by_decode(self):
        oversized = tlv(0x30, integer_record(1) + integer_record(2))
        data = oversized + integer_record(9)

        for codec in (ber, der):
            try:
                codec.decode(data, frame_limits=(7, 8))
            except error.FrameLimitError as exc:
                assert exc.limit == 'bytes', codec.__name__
            else:
                raise AssertionError('decode() did not raise FrameLimitError')

    def test_header_not_complete_at_budget_raises_directly(self):
        # 30 82 01 00 ...: the long-form length header needs 4 octets;
        # B=2 is exhausted right after the 0x82 length-first octet.
        data = bytes((0x30, 0x82, 0x01, 0x00)) + b'\x00' * 256 + integer_record(7)

        for codec in (ber, der):
            iterator = iter(codec.StreamingDecoder(
                io.BytesIO(data), frame_limits=(2, 8)))

            try:
                next(iterator)
            except error.FrameLimitError as exc:
                assert exc.limit == 'bytes'
            else:
                raise AssertionError('header budget error was yielded')

            try:
                codec.decode(data, frame_limits=(2, 8))
            except error.FrameLimitError as exc:
                assert exc.limit == 'bytes'
            else:
                raise AssertionError('decode() header budget did not raise')

    def test_budget_one_rejects_any_two_octet_header(self):
        for codec in (ber, der):
            try:
                list(codec.StreamingDecoder(
                    io.BytesIO(integer_record(1)), frame_limits=(1, 4)))
            except error.FrameLimitError as exc:
                assert exc.limit == 'bytes'
            else:
                raise AssertionError('B=1 did not raise')

    def test_discard_reads_are_bounded_and_not_retained(self):
        # 5000-octet OCTET STRING frame (5004 bytes total) rejected by
        # B=100; the skip must request at most 4096 octets per read and
        # the following record must still decode.
        big_frame = tlv(0x04, b'Z' * 5000)
        assert len(big_frame) == 5004

        source = ChunkedNonSeekableStream(
            big_frame + integer_record(42), chunk=1)
        decoder = ber.StreamingDecoder(source, frame_limits=(100, 16))

        items, status = drain(decoder)
        assert status == 'stop', status

        terminal = terminal_items(items)
        assert isinstance(terminal[0], error.FrameLimitError)
        assert terminal[0].limit == 'bytes'
        assert int(terminal[1]) == 42

        assert max(source.read_sizes) <= 4096
        assert 4096 in source.read_sizes  # large skip is chunked, not one read

    def test_byte_accounting_counts_header_and_each_wire_byte_once(self):
        # A frame whose total is exactly B is accepted (header included).
        frame = tlv(0x04, b'abc')  # 04 03 61 62 63 -> 5 bytes
        assert len(frame) == 5

        items = list(ber.StreamingDecoder(
            io.BytesIO(frame), frame_limits=(5, 4)))
        assert len(items) == 1
        assert bytes(items[0]) == b'abc'

        # B=4 rejects the same frame by the declared endpoint.
        items, status = drain(ber.StreamingDecoder(
            io.BytesIO(frame + integer_record(1)), frame_limits=(4, 4)))
        terminal = terminal_items(items)
        assert isinstance(terminal[0], error.FrameLimitError)
        assert terminal[0].limit == 'bytes'
        assert int(terminal[1]) == 1


class FramedDepthLimitTestCase(BaseTestCase):
    def test_nested_depth_limit_rejects_at_offending_header(self):
        # depth-3 frame: root SEQUENCE (layer 1) -> inner SEQUENCE (2)
        # -> INTEGER (3).  D=2 rejects when the INTEGER header is read.
        deep = nested_sequence(3)
        assert deep == bytes((0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x2a))

        data = integer_record(1) + deep + integer_record(3)

        for codec in (ber, der):
            items, status = drain(codec.StreamingDecoder(
                io.BytesIO(data), frame_limits=(128, 2)))
            assert status == 'stop', (codec.__name__, status)

            terminal = terminal_items(items)
            assert [int(t) for t in (terminal[0], terminal[2])] == [1, 3]
            rejection = terminal[1]
            assert isinstance(rejection, error.FrameLimitError)
            assert rejection.limit == 'depth'

            # D=3 admits the whole nesting.
            items = list(codec.StreamingDecoder(
                io.BytesIO(data), frame_limits=(128, 3)))
            assert not any(
                isinstance(item, error.FrameLimitError) for item in items)
            assert len(items) == 3

    def test_root_counts_as_one_layer(self):
        frame = integer_record(1)  # a bare root TLV is depth 1

        items = list(ber.StreamingDecoder(
            io.BytesIO(frame), frame_limits=(16, 1)))
        assert len(items) == 1
        assert int(items[0]) == 1

    def test_explicit_tagging_wrapper_counts_as_layer(self):
        # [0] EXPLICIT { INTEGER 1 }: wrapper is layer 1, INTEGER layer 2.
        explicit = bytes((0xA0, 0x03, 0x02, 0x01, 0x01))

        for codec in (ber, der):
            items, status = drain(codec.StreamingDecoder(
                io.BytesIO(explicit), frame_limits=(16, 1)))
            terminal = terminal_items(items)
            assert len(terminal) == 1
            assert isinstance(terminal[0], error.FrameLimitError)
            assert terminal[0].limit == 'depth', codec.__name__

            items = list(codec.StreamingDecoder(
                io.BytesIO(explicit), frame_limits=(16, 2)))
            assert not any(
                isinstance(item, error.FrameLimitError) for item in items)
            assert int(items[0]) == 1

    def test_depth_rejection_does_not_decode_offending_value(self):
        # D=1: the child SEQUENCE header (layer 2) is complete and
        # already exceeds the depth budget, so its value (arbitrary
        # garbage) must never be decoded.  The frame is still skipped to
        # its declared endpoint and the next record decodes.
        #
        # Root SEQUENCE length 4: child SEQUENCE header ``30 02`` followed
        # by two garbage value octets.
        malformed_deep = bytes((0x30, 0x04, 0x30, 0x02, 0xFF, 0xFF))
        data = integer_record(5) + malformed_deep + integer_record(6)

        items, status = drain(ber.StreamingDecoder(
            io.BytesIO(data), frame_limits=(128, 1)))
        assert status == 'stop', status

        terminal = terminal_items(items)
        assert int(terminal[0]) == 5
        assert isinstance(terminal[1], error.FrameLimitError)
        assert terminal[1].limit == 'depth'
        assert int(terminal[2]) == 6

    def test_decode_raises_depth_error(self):
        deep = nested_sequence(4)

        for codec in (ber, der):
            try:
                codec.decode(deep, frame_limits=(128, 2))
            except error.FrameLimitError as exc:
                assert exc.limit == 'depth'
            else:
                raise AssertionError('decode() did not raise depth error')


class FramedStreamEofTestCase(BaseTestCase):
    def test_clean_end_between_records(self):
        decoder = ber.StreamingDecoder(
            io.BytesIO(integer_record(1)), frame_limits=(16, 4))
        items, status = drain(decoder)
        assert status == 'stop'
        terminal = terminal_items(items)
        assert len(terminal) == 1
        assert int(terminal[0]) == 1

    def test_empty_stream_is_normal_end(self):
        items, status = drain(ber.StreamingDecoder(
            io.BytesIO(b''), frame_limits=(16, 4)))
        assert status == 'stop'
        assert items == []

    def test_truncated_record_raises_end_of_stream(self):
        # Top-level SEQUENCE declares 16 content octets but only 3 exist.
        truncated = bytes((0x30, 0x10, 0x02, 0x01, 0x01))

        for codec in (ber, der):
            items, status = drain(codec.StreamingDecoder(
                io.BytesIO(truncated), frame_limits=(128, 8)))
            assert status[0] == 'raised'
            assert isinstance(status[1], error.EndOfStreamError), (
                codec.__name__, status[1])

            try:
                codec.decode(truncated, frame_limits=(128, 8))
            except error.EndOfStreamError:
                pass
            else:
                raise AssertionError('decode() tolerated truncated record')

    def test_partial_top_header_at_eof_raises_end_of_stream(self):
        items, status = drain(ber.StreamingDecoder(
            io.BytesIO(b'\x30'), frame_limits=(128, 8)))
        assert status[0] == 'raised'
        assert isinstance(status[1], error.EndOfStreamError)

    def test_top_level_indefinite_length_is_pyasn1_error(self):
        indefinite = bytes((0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00))

        for codec in (ber, der):
            items, status = drain(codec.StreamingDecoder(
                io.BytesIO(indefinite), frame_limits=(128, 8)))
            assert status[0] == 'raised'
            assert isinstance(status[1], error.PyAsn1Error)
            assert not isinstance(status[1], error.FrameLimitError)

            try:
                codec.decode(indefinite, frame_limits=(128, 8))
            except error.FrameLimitError:
                raise AssertionError('indefinite length must not be a limit error')
            except error.PyAsn1Error:
                pass
            else:
                raise AssertionError('indefinite top-level tolerated')

    def test_other_format_error_propagates_as_pyasn1_error(self):
        # Unknown tag with a simple format and no schema is a decoder
        # error (same substrate as ErrorOnDecodingTestCase).
        bad = bytes((0x00, 0x01, 0x02))

        items, status = drain(ber.StreamingDecoder(
            io.BytesIO(bad), frame_limits=(128, 8)))
        assert status[0] == 'raised'
        assert isinstance(status[1], error.PyAsn1Error)


class FlakyNoneStream(object):
    """Non-seekable source whose first read returns ``None`` once.

    After the temporary ``None`` the full in-memory substrate is served
    in requested-sized chunks.  Exercises the None-safe caching wrapper
    used for non-seekable streams.
    """

    def __init__(self, data):
        self._data = data
        self._pos = 0
        self._none_pending = True

    def read(self, size=-1):
        if self._none_pending:
            self._none_pending = False
            return None

        if size is None or size < 0:
            size = len(self._data) - self._pos

        chunk = self._data[self._pos:self._pos + size]
        self._pos += len(chunk)
        return chunk

    def seekable(self):
        return False


class FragmentedFramedStreamingTestCase(BaseTestCase):
    def test_nonblocking_stream_yields_underruns_and_resumes(self):
        oversized = tlv(0x30, integer_record(1) + integer_record(2))
        source = NonBlockingStream(
            integer_record(1) + oversized + integer_record(2))

        decoder = ber.StreamingDecoder(source, frame_limits=(7, 10))
        items, status = drain(decoder)
        assert status == 'stop', status

        underruns = [
            item for item in items
            if isinstance(item, error.SubstrateUnderrunError)]
        assert underruns  # temporary None reads are reported, not fatal

        terminal = terminal_items(items)
        assert int(terminal[0]) == 1
        assert isinstance(terminal[1], error.FrameLimitError)
        assert terminal[1].limit == 'bytes'
        assert int(terminal[2]) == 2

    def test_repo_restartable_fixture_with_schema_and_limits(self):
        # Exact substrate/schema from
        # RestartableDecoderTestCase in tests/codec/ber/test_decoder.py.
        schema = univ.SequenceOf(componentType=univ.OctetString())
        substrate = bytes(
            (48, 26,
             4, 11, 113, 117, 105, 99, 107, 32, 98, 114, 111, 119, 110,
             4, 11, 113, 117, 105, 99, 107, 32, 98, 114, 111, 119, 110))
        source = NonBlockingStream(substrate)

        decoder = ber.StreamingDecoder(
            source, asn1Spec=schema, frame_limits=(1024, 10))

        iterator = iter(decoder)
        value = None
        steps = 0

        while True:
            try:
                result = next(iterator)
            except StopIteration:
                break

            steps += 1
            assert steps < 1000

            if isinstance(result, error.SubstrateUnderrunError):
                # Existing bytes are retained while paused; the context
                # may carry the in-progress schema object.
                continue

            assert value is None
            value = result

        assert isinstance(value, univ.SequenceOf)
        assert value.isValue
        assert len(value) == 2
        assert bytes(value[0]) == b'quick brown'
        assert bytes(value[1]) == b'quick brown'

    def test_chunked_nonseekable_stream_recovers_after_depth_rejection(self):
        deep = nested_sequence(5)  # depth 5 > D=3
        source = ChunkedNonSeekableStream(
            integer_record(1) + deep + integer_record(2), chunk=3)

        decoder = ber.StreamingDecoder(source, frame_limits=(256, 3))
        items, status = drain(decoder)
        assert status == 'stop', status

        terminal = terminal_items(items)
        assert int(terminal[0]) == 1
        assert isinstance(terminal[1], error.FrameLimitError)
        assert terminal[1].limit == 'depth'
        assert int(terminal[2]) == 2

    def test_temporary_none_from_nonseekable_stream_is_resumed(self):
        source = FlakyNoneStream(integer_record(1) + integer_record(2))
        decoder = ber.StreamingDecoder(source, frame_limits=(32, 6))

        items, status = drain(decoder)
        assert status == 'stop', status

        underruns = [
            item for item in items
            if isinstance(item, error.SubstrateUnderrunError)]
        assert underruns  # the initial None is reported as an underrun

        terminal = terminal_items(items)
        assert [int(item) for item in terminal] == [1, 2]

    def test_caching_wrapper_survives_none_raw_read(self):
        from pyasn1.codec import streaming

        class RawNoneOnce(object):
            def __init__(self):
                self.calls = 0

            def read(self, size=-1):
                self.calls += 1
                if self.calls == 1:
                    return None
                return b'\x02\x01\x01'

        wrapper = streaming.CachingStreamWrapper(RawNoneOnce())

        assert wrapper.read(1) is None
        assert wrapper.read(3) == b'\x02\x01\x01'


class OpenTypesFramedTestCase(BaseTestCase):
    """Open-type fixtures reused from tests/codec/ber/test_decoder.py."""

    @staticmethod
    def _schemas():
        open_type = opentype.OpenType(
            'id', {1: univ.Integer(), 2: univ.OctetString()})

        untagged = univ.Sequence(componentType=namedtype.NamedTypes(
            namedtype.NamedType('id', univ.Integer()),
            namedtype.NamedType('blob', univ.Any(), openType=open_type)))

        explicit = univ.Sequence(componentType=namedtype.NamedTypes(
            namedtype.NamedType('id', univ.Integer()),
            namedtype.NamedType(
                'blob',
                univ.Any().subtype(explicitTag=tag.Tag(
                    tag.tagClassContext, tag.tagFormatSimple, 3)),
                openType=open_type)))

        set_of = univ.Sequence(componentType=namedtype.NamedTypes(
            namedtype.NamedType('id', univ.Integer()),
            namedtype.NamedType(
                'blob', univ.SetOf(componentType=univ.Any()),
                openType=open_type)))

        return untagged, explicit, set_of

    def test_untagged_open_types_under_limits_ber_and_der(self):
        untagged, _, _ = self._schemas()
        data = bytes((48, 6, 2, 1, 1, 2, 1, 12))

        for codec in (ber, der):
            items = list(codec.StreamingDecoder(
                io.BytesIO(data), asn1Spec=untagged,
                frame_limits=(1024, 10), decodeOpenTypes=True))
            assert len(items) == 1
            assert int(items[0][0]) == 1
            assert int(items[0][1]) == 12

            value, tail = codec.decode(
                data, asn1Spec=untagged, frame_limits=(1024, 10),
                decodeOpenTypes=True)
            assert not tail
            assert int(value[1]) == 12

    def test_explicitly_tagged_open_types_under_limits(self):
        _, explicit, _ = self._schemas()
        data = bytes((48, 8, 2, 1, 1, 163, 3, 2, 1, 12))

        for codec in (ber, der):
            value, tail = codec.decode(
                data, asn1Spec=explicit, frame_limits=(1024, 10),
                decodeOpenTypes=True)
            assert not tail
            assert int(value[0]) == 1
            assert int(value[1]) == 12

    def test_set_of_open_types_under_limits(self):
        _, _, set_of = self._schemas()
        data = bytes((48, 8, 2, 1, 1, 49, 3, 2, 1, 12))

        value, tail = ber.decode(
            data, asn1Spec=set_of, frame_limits=(1024, 10),
            decodeOpenTypes=True)
        assert not tail
        assert int(value[0]) == 1
        assert int(value[1][0]) == 12

        items = list(ber.StreamingDecoder(
            io.BytesIO(data), asn1Spec=set_of,
            frame_limits=(1024, 10), decodeOpenTypes=True))
        assert len(items) == 1
        assert int(items[0][1][0]) == 12

    def test_any_redecode_preserves_original_depth(self):
        # Untagged open-type fixture: the blob TLV ``02 01 0C`` is first
        # counted as the second layer of the outer SEQUENCE and then
        # re-decoded from its captured octets by the open-type machinery;
        # the preserved depth is 2, so D=2 admits it while D=1 rejects
        # the outer INTEGER component (layer 2) first.
        untagged, _, _ = self._schemas()
        data = bytes((48, 6, 2, 1, 1, 2, 1, 12))

        admitted = list(ber.StreamingDecoder(
            io.BytesIO(data), asn1Spec=untagged,
            frame_limits=(1024, 2), decodeOpenTypes=True))
        assert len(admitted) == 1
        assert not isinstance(admitted[0], error.FrameLimitError)
        assert int(admitted[0][1]) == 12

        items, status = drain(ber.StreamingDecoder(
            io.BytesIO(data), asn1Spec=untagged,
            frame_limits=(1024, 1), decodeOpenTypes=True))
        terminal = terminal_items(items)
        assert len(terminal) == 1
        assert isinstance(terminal[0], error.FrameLimitError)
        assert terminal[0].limit == 'depth'

    def test_open_type_unknown_governor_keeps_raw_any(self):
        _, explicit, _ = self._schemas()
        # Governor id=3 has no open-type mapping; the blob stays an Any.
        data = bytes((48, 8, 2, 1, 3, 163, 3, 2, 1, 12))

        value, tail = der.decode(
            data, asn1Spec=explicit, frame_limits=(1024, 10),
            decodeOpenTypes=True)
        assert not tail
        assert int(value[0]) == 3
        assert bytes(value[1]) == bytes((0x02, 0x01, 0x0C))


class DecodeFramedApiTestCase(BaseTestCase):
    def test_decode_only_handles_first_record_and_returns_remainder(self):
        data = integer_record(1) + integer_record(2) + integer_record(3)

        value, tail = ber.decode(data, frame_limits=(16, 4))
        assert int(value) == 1
        assert tail == integer_record(2) + integer_record(3)

        value, tail = der.decode(data, frame_limits=(16, 4))
        assert int(value) == 1
        assert tail == integer_record(2) + integer_record(3)

    def test_decode_with_schema_and_limits(self):
        schema = univ.SequenceOf(componentType=univ.Integer())
        data = tlv(0x30, integer_record(1) + integer_record(2))

        value, tail = ber.decode(data, asn1Spec=schema, frame_limits=(64, 4))
        assert not tail
        assert [int(component) for component in value] == [1, 2]

    def test_decode_over_bytes_and_depth_raises_frame_limit_error(self):
        data_bytes = tlv(0x04, b'x' * 100)
        try:
            ber.decode(data_bytes, frame_limits=(10, 4))
        except error.FrameLimitError as exc:
            assert exc.limit == 'bytes'
        else:
            raise AssertionError('expected bytes FrameLimitError')

        data_depth = nested_sequence(5)
        try:
            der.decode(data_depth, frame_limits=(64, 2))
        except error.FrameLimitError as exc:
            assert exc.limit == 'depth'
        else:
            raise AssertionError('expected depth FrameLimitError')

    def test_streaming_decoder_is_reusable_as_iterator_protocol(self):
        # The class exposes the documented constructor signature and the
        # DER subclass inherits the framed behaviour.
        assert ber.StreamingDecoder is not der.StreamingDecoder
        assert der.StreamingDecoder.SINGLE_ITEM_DECODER is not \
            ber.StreamingDecoder.SINGLE_ITEM_DECODER

        data = integer_record(7)
        decoder = der.StreamingDecoder(
            io.BytesIO(data), frame_limits=(16, 4))
        assert isinstance(decoder, der.StreamingDecoder)
        assert [int(item) for item in decoder] == [7]


suite = unittest.TestLoader().loadTestsFromModule(sys.modules[__name__])


if __name__ == '__main__':
    unittest.TextTestRunner(verbosity=2).run(suite)
