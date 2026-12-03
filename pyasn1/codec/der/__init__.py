# This file is necessary to make this directory a package.

# Lazy re-exports (PEP 562) of the DER decoder API; see the BER package
# initialiser for the reason the decoder is not imported eagerly.
__all__ = ['Decoder', 'StreamingDecoder', 'decode']


def __getattr__(name):
    if name in __all__:
        from pyasn1.codec.der import decoder as _decoder

        return getattr(_decoder, name)

    raise AttributeError('module %r has no attribute %r' % (__name__, name))
