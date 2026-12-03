# This file is necessary to make this directory a package.

# The decoder API is exposed lazily (PEP 562) so that importing the
# ``pyasn1.codec.ber`` package (for example via
# ``pyasn1.type.univ`` importing ``pyasn1.codec.ber.eoo``) does not pull
# in the decoder module and its import-time dependencies.
__all__ = ['Decoder', 'StreamingDecoder', 'decode']


def __getattr__(name):
    if name in __all__:
        from pyasn1.codec.ber import decoder as _decoder

        return getattr(_decoder, name)

    raise AttributeError('module %r has no attribute %r' % (__name__, name))
