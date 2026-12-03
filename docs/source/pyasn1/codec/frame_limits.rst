Frame-limited streaming decoding
--------------------------------

The BER and DER :class:`~pyasn1.codec.ber.decoder.StreamingDecoder`
classes and the ``pyasn1.codec.ber.decoder.decode`` /
``pyasn1.codec.der.decoder.decode`` one-shot callables accept an optional
``frame_limits=(B, D)`` argument that bounds every top-level ASN.1
record read from a continuous stream:

* ``B`` is the maximum number of octets a record may occupy, including
  its tag and length header.  Each wire octet is counted once.
* ``D`` is the maximum TLV nesting depth.  The top-level record counts
  as layer one; explicit tagging wrappers count as layers; ANY and
  open-type re-decoding of the same TLV keep the original layer count
  while genuine nested sub-layers still count; end-of-contents markers
  do not count.

Both values must be positive integers; booleans are rejected (``True``
is an :class:`int` subclass in Python but is not a valid limit).  Invalid
values, or combining ``frame_limits`` with the legacy ``substrateFun``,
``tagMap`` or ``typeMap`` options, raise :class:`ValueError`.  Omitting
``frame_limits`` keeps the historical, unbounded behaviour.

Only definite-length top-level TLV records are accepted in framed mode.
A top-level indefinite-length encoding (or any other malformed substrate)
raises :class:`~pyasn1.error.PyAsn1Error`.

Streaming a sequence of records
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``StreamingDecoder`` is a suspendible iterator.  While a record is being
read from a non-seekable or non-blocking source it yields
:class:`~pyasn1.error.SubstrateUnderrunError` markers; call the iterator
again after more data becomes available and decoding resumes with the
octets already received.  No half-decoded value is ever yielded.

When a record exceeds ``B`` or ``D`` and its top-level endpoint is
known, the decoder discards the whole record up to that endpoint (discard
reads request at most 4096 octets at a time and skipped octets are not
retained) and only then yields a
:class:`~pyasn1.error.FrameLimitError` whose ``limit`` attribute is
``'bytes'`` or ``'depth'``.  Iteration then continues with the next
record, so one oversized record never desynchronizes the stream.  If the
top-level header itself cannot be completed within ``B`` octets,
:class:`~pyasn1.error.FrameLimitError` is raised directly because no
endpoint is known to skip to.  End of stream in the middle of a record
raises :class:`~pyasn1.error.EndOfStreamError`; a clean end between
records ends the iteration.

.. code-block:: python

    import io
    from pyasn1 import error
    from pyasn1.codec.ber import decoder as ber

    records = (
        b'\x02\x01\x01'                       # INTEGER 1 (3 octets)
        + oversized_or_deep_frame             # rejected, skipped whole
        + b'\x02\x01\x02'                     # INTEGER 2
    )

    decoder = ber.StreamingDecoder(
        io.BytesIO(records),
        frame_limits=(1024, 16),             # at most 1024 octets, 16 layers
    )

    for item in decoder:
        if isinstance(item, error.SubstrateUnderrunError):
            # The source is temporarily short; feed more data and
            # iterate again (the generator keeps its progress).
            continue
        if isinstance(item, error.FrameLimitError):
            print('rejected record, limit =', item.limit)
            continue
        print('decoded record:', item)

The same API is available from the DER codec (its stricter rules, such as
rejecting indefinite length encodings, still apply to nested content):

.. code-block:: python

    from pyasn1.codec.der import decoder as der

    for item in der.StreamingDecoder(stream, asn1Spec=schema,
                                     frame_limits=(B, D),
                                     decodeOpenTypes=True):
        ...

One-shot ``decode``
~~~~~~~~~~~~~~~~~~~

``decode(data, asn1Spec=None, frame_limits=(B, D))`` handles only the
first record.  On success it returns the usual
``(asn1_object, unprocessed_tail)`` tuple; when the first record violates
a limit it raises :class:`~pyasn1.error.FrameLimitError` directly:

.. code-block:: python

    from pyasn1 import error
    from pyasn1.codec.der import decoder as der

    try:
        value, remainder = der.decode(data, asn1Spec=schema,
                                     frame_limits=(1024, 16))
    except error.FrameLimitError as exc:
        print('first record rejected by', exc.limit)  # 'bytes' / 'depth'

Using schemas and open types
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``asn1Spec``, ``decodeOpenTypes``, ``openTypes`` and all other codec
options keep their original meaning; the framed driver only adds the
byte/depth guard around the standard BER/DER/CER decoding machinery.
The repository's open-type fixtures work unchanged:

.. code-block:: python

    open_type = opentype.OpenType('id', {1: univ.Integer(),
                                         2: univ.OctetString()})
    schema = univ.Sequence(componentType=namedtype.NamedTypes(
        namedtype.NamedType('id', univ.Integer()),
        namedtype.NamedType('blob', univ.Any(), openType=open_type)))

    value, tail = ber.decode(
        substrate, asn1Spec=schema, frame_limits=(1024, 16),
        decodeOpenTypes=True)

See also :class:`pyasn1.error.FrameLimitError`.
