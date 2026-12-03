#
# This file is part of pyasn1 software.
#
# Copyright (c) 2005-2020, Ilya Etingof <etingof@gmail.com>
# License: https://pyasn1.readthedocs.io/en/latest/license.html
#
import sys
import unittest

from tests.base import BaseTestCase

from pyasn1.type import univ
from pyasn1.type import namedtype
from pyasn1.type import tag
from pyasn1.error import PyAsn1Error


class _DescriptionMixin(object):
    """Nested-fields fixture shared by the sealing tests."""

    def _buildDescription(self):
        class Nick(univ.Sequence):
            componentType = namedtype.NamedTypes(
                namedtype.NamedType('value', univ.OctetString())
            )

        class Description(univ.Sequence):
            componentType = namedtype.NamedTypes(
                namedtype.NamedType('name', univ.OctetString()),
                namedtype.OptionalNamedType('nick', Nick()),
                namedtype.DefaultedNamedType('age', univ.Integer(40)),
                namedtype.DefaultedNamedType(
                    'numbers',
                    univ.SequenceOf(
                        componentType=univ.Integer()
                    ).setComponentByPosition(0, 1)),
            )

        description = Description()
        description['name'] = 'Smith'
        return description, Nick


class SealBasicsTestCase(_DescriptionMixin, BaseTestCase):

    def testSealedFlag(self):
        value, _ = self._buildDescription()

        snapshot = value.seal()

        assert snapshot.isSealed
        assert not value.isSealed
        assert isinstance(snapshot, value.__class__)
        assert snapshot.tagSet == value.tagSet

    def testSealIsIdempotent(self):
        snapshot, _ = self._buildDescription()
        snapshot = snapshot.seal()

        assert snapshot.seal() is snapshot

    def testSimpleTypeSealReturnsSelf(self):
        value = univ.Integer(123)

        assert value.seal() is value
        assert value.isSealed

    def testFieldOrderAndValuesPreserved(self):
        class Nested(univ.Sequence):
            componentType = namedtype.NamedTypes(
                namedtype.NamedType('inner', univ.OctetString()))

        class Root(univ.Sequence):
            componentType = namedtype.NamedTypes(
                namedtype.NamedType('first', univ.Integer()),
                namedtype.NamedType('second', Nested()),
                namedtype.NamedType('third', univ.Boolean()))

        root = Root()
        root.setComponents(1, Nested().setComponents(b'abc'), True)

        snapshot = root.seal()

        assert list(snapshot.keys()) == ['first', 'second', 'third']
        assert int(snapshot['first']) == 1
        assert snapshot['second']['inner'] == b'abc'
        assert bool(snapshot['third']) is True
        assert isinstance(snapshot['second'], Nested)
        assert snapshot['second'].isSealed


class MissingFieldsTestCase(_DescriptionMixin, BaseTestCase):

    def testInstantiateFalseKeepsMissingFields(self):
        snapshot, _ = self._buildDescription()
        snapshot = snapshot.seal()

        assert snapshot.getComponentByName(
            'nick', instantiate=False) is univ.noValue
        assert snapshot.getComponentByPosition(
            1, instantiate=False) is univ.noValue
        assert snapshot.getComponentByPosition(
            2, instantiate=False) is univ.noValue

    def testReadingDefaultDoesNotFillField(self):
        snapshot, _ = self._buildDescription()
        snapshot = snapshot.seal()

        assert int(snapshot['age']) == 40
        assert list(snapshot['numbers']) == [univ.Integer(1)]

        # neither default got stored into the snapshot
        assert snapshot.getComponentByPosition(
            2, instantiate=False) is univ.noValue
        assert snapshot.getComponentByPosition(
            3, instantiate=False) is univ.noValue

    def testIterationAndValuesDoNotFillFields(self):
        snapshot, _ = self._buildDescription()
        snapshot = snapshot.seal()

        list(snapshot.values())
        list(snapshot.keys())
        list(snapshot.items())

        assert snapshot.getComponentByName(
            'nick', instantiate=False) is univ.noValue
        assert snapshot.getComponentByPosition(
            2, instantiate=False) is univ.noValue

    def testSynthesizedDefaultIsReadOnly(self):
        snapshot, _ = self._buildDescription()
        snapshot = snapshot.seal()

        numbers = snapshot['numbers']
        assert numbers.isSealed

        try:
            numbers.append(2)
        except TypeError:
            pass
        else:
            assert 0, 'synthesized default is writable'


class ReadOnlyTestCase(_DescriptionMixin, BaseTestCase):

    def testSequenceWriteOperationsRaiseTypeError(self):
        snapshot, _ = self._buildDescription()
        snapshot = snapshot.seal()

        for operation in (
                lambda: snapshot.__setitem__('name', b'x'),
                lambda: snapshot.setComponentByName('name', b'x'),
                lambda: snapshot.setComponentByPosition(0, b'x'),
                lambda: snapshot.setComponents(name=b'x'),
                lambda: snapshot.update(name=b'x'),
                lambda: snapshot.clear(),
                lambda: snapshot.reset(),
                lambda: snapshot.__delitem__('name')):
            try:
                operation()
            except TypeError:
                continue
            assert 0, 'sealed Sequence accepted a write operation'

    def testSequenceOfWriteOperationsRaiseTypeError(self):
        value = univ.SequenceOf(componentType=univ.Integer())
        value.extend([1, 2, 3])
        snapshot = value.seal()

        for operation in (
                lambda: snapshot.append(4),
                lambda: snapshot.extend([4]),
                lambda: snapshot.__setitem__(0, 9),
                lambda: snapshot.setComponentByPosition(0, 9),
                lambda: snapshot.sort(),
                lambda: snapshot.reverse(),
                lambda: snapshot.clear(),
                lambda: snapshot.reset(),
                lambda: snapshot.__delitem__(0)):
            try:
                operation()
            except TypeError:
                continue
            assert 0, 'sealed SequenceOf accepted a write operation'

    def testChoiceWriteOperationsRaiseTypeError(self):
        class MyChoice(univ.Choice):
            componentType = namedtype.NamedTypes(
                namedtype.NamedType('name', univ.OctetString()),
                namedtype.NamedType('amount', univ.Boolean()))

        choice = MyChoice()
        choice['name'] = 'abc'
        snapshot = choice.seal()

        for operation in (
                lambda: snapshot.setComponentByName('amount', True),
                lambda: snapshot.setComponentByPosition(1, True),
                lambda: snapshot.clear(),
                lambda: snapshot.__delitem__(0)):
            try:
                operation()
            except TypeError:
                continue
            assert 0, 'sealed Choice accepted a write operation'

    def testNestedSnapshotIsReadOnly(self):
        class Box(univ.Sequence):
            componentType = namedtype.NamedTypes(
                namedtype.NamedType(
                    'numbers',
                    univ.SequenceOf(componentType=univ.Integer())))

        box = Box()
        box['numbers'].extend([1, 2])
        snapshot = box.seal()

        try:
            snapshot['numbers'].append(3)
        except TypeError:
            pass
        else:
            assert 0, 'nested sealed component is writable'


class IndependenceTestCase(_DescriptionMixin, BaseTestCase):

    def testLaterMutationsDoNotAffectSnapshot(self):
        value, Nick = self._buildDescription()
        snapshot = value.seal()

        value['nick'] = Nick().setComponents(b'Johnny')
        value['name'] = 'Changed'
        value['age'] = 99

        assert snapshot['name'] == b'Smith'
        assert snapshot.getComponentByName(
            'nick', instantiate=False) is univ.noValue
        assert int(snapshot['age']) == 40

    def testMutatingChildObjectDoesNotAffectSnapshot(self):
        class Item(univ.Sequence):
            componentType = namedtype.NamedTypes(
                namedtype.NamedType('code', univ.Integer()))

        item = Item()
        item['code'] = 1

        class Holder(univ.Sequence):
            componentType = namedtype.NamedTypes(
                namedtype.NamedType('item', Item()))

        holder = Holder()
        holder['item'] = item
        snapshot = holder.seal()

        item['code'] = 2

        assert int(snapshot['item']['code']) == 1

    def testMutatingConstructedDefaultDoesNotAffectSnapshot(self):
        value, _ = self._buildDescription()
        snapshot = value.seal()

        schema_default = type(value).componentType[3].asn1Object
        schema_default.append(2)

        assert [int(x) for x in snapshot['numbers']] == [1]

    def testSealDoesNotMutateOriginal(self):
        value, _ = self._buildDescription()
        before = list(value._componentValues)

        value.seal()

        assert value._componentValues == before
        assert value._componentValues[1] is univ.noValue
        assert value._componentValues[2] is univ.noValue


class SharedObjectTestCase(BaseTestCase):

    def _buildHolder(self):
        class Item(univ.Sequence):
            componentType = namedtype.NamedTypes(
                namedtype.NamedType('code', univ.Integer()),
                namedtype.NamedType('label', univ.OctetString()))

        class Holder(univ.Sequence):
            componentType = namedtype.NamedTypes(
                namedtype.NamedType('first', Item()),
                namedtype.NamedType('second', Item()))

        item = Item()
        item.setComponents(1, b'a')

        holder = Holder()
        holder['first'] = item
        holder['second'] = item
        return holder, item

    def testSharedObjectKeepsIdentityWithinSnapshot(self):
        holder, _ = self._buildHolder()

        snapshot = holder.seal()

        assert snapshot['first'] is snapshot['second']
        assert snapshot['first'].isSealed

    def testResealingReflectsChangesInBothPlaces(self):
        holder, item = self._buildHolder()

        old = holder.seal()

        item['label'] = b'b'
        new = holder.seal()

        assert new['first'] is new['second']
        assert new['first']['label'] == b'b'
        assert new['second']['label'] == b'b'
        assert old['first'] is old['second']
        assert old['first']['label'] == b'a'
        assert old['second']['label'] == b'a'

    def testUnchangedChildIsReusedAcrossSnapshots(self):
        class Item(univ.Sequence):
            componentType = namedtype.NamedTypes(
                namedtype.NamedType('code', univ.Integer()))

        class Holder(univ.Sequence):
            componentType = namedtype.NamedTypes(
                namedtype.NamedType('first', Item()),
                namedtype.NamedType('second', Item()))

        first = Item(); first['code'] = 1
        second = Item(); second['code'] = 2
        holder = Holder()
        holder['first'] = first
        holder['second'] = second

        old = holder.seal()

        second['code'] = 22
        new = holder.seal()

        assert old['first'] is new['first']
        assert old['second'] is not new['second']


class ChoiceSealTestCase(BaseTestCase):

    def _buildChoice(self):
        class InnerChoice(univ.Choice):
            componentType = namedtype.NamedTypes(
                namedtype.NamedType('count', univ.Integer()),
                namedtype.NamedType('flag', univ.Boolean()))

        class MyChoice(univ.Choice):
            componentType = namedtype.NamedTypes(
                namedtype.NamedType('name', univ.OctetString()),
                namedtype.NamedType('inner', InnerChoice()))

        return MyChoice

    def testChosenBranchPreserved(self):
        choice = self._buildChoice()()
        choice['name'] = 'abc'

        snapshot = choice.seal()

        assert snapshot.getName() == 'name'
        assert snapshot.getComponent() == b'abc'
        assert len(snapshot) == 1
        assert list(snapshot.keys()) == ['name']

    def testNestedChosenBranchPreserved(self):
        choice = self._buildChoice()()
        choice['inner'].setComponentByName('count', 7)

        snapshot = choice.seal()

        assert snapshot.getName() == 'inner'
        assert snapshot.getComponent().getName() == 'count'
        assert int(snapshot.getComponent().getComponent()) == 7

    def testUnchosenBranchStaysMissing(self):
        choice = self._buildChoice()()
        choice['name'] = 'abc'
        snapshot = choice.seal()

        assert snapshot.getComponentByName(
            'inner', instantiate=False) is univ.noValue

        # switching the original branch does not touch the snapshot
        choice.setComponentByName('inner')
        choice['inner'].setComponentByName('count', 1)
        assert snapshot.getName() == 'name'

    def testUnchosenChoiceFailsToSeal(self):
        choice = self._buildChoice()()

        try:
            choice.seal()
        except PyAsn1Error:
            pass
        else:
            assert 0, 'sealed a Choice without a chosen branch'

        assert not choice.isSealed


class ValidationTestCase(BaseTestCase):

    def testMissingMandatoryFieldRaises(self):
        class Root(univ.Sequence):
            componentType = namedtype.NamedTypes(
                namedtype.NamedType('required', univ.Integer()),
                namedtype.OptionalNamedType('optional', univ.OctetString()))

        root = Root()
        root['optional'] = b'x'

        try:
            root.seal()
        except PyAsn1Error:
            pass
        else:
            assert 0, 'sealed a value with a missing mandatory field'

        assert not root.isSealed

    def testMandatorySchemaComponentRaises(self):
        class Inner(univ.Sequence):
            componentType = namedtype.NamedTypes(
                namedtype.NamedType('x', univ.Integer()))

        class Root(univ.Sequence):
            componentType = namedtype.NamedTypes(
                namedtype.NamedType('a', univ.Integer()),
                namedtype.NamedType('b', Inner()))

        root = Root()
        root['a'] = 1
        root['b']  # instantiate, but never assign

        try:
            root.seal()
        except PyAsn1Error:
            pass
        else:
            assert 0, 'sealed a schema-only mandatory component'

    def testSequenceOfSchemaElementRaises(self):
        value = univ.SequenceOf(componentType=univ.Integer())
        value[0] = 1
        value.getComponentByPosition(1)  # unassigned schema slot

        try:
            value.seal()
        except PyAsn1Error:
            pass
        else:
            assert 0, 'sealed a SequenceOf holding a schema element'

    def testCircularReferenceRaises(self):
        class Node(univ.Sequence):
            componentType = namedtype.NamedTypes(
                namedtype.OptionalNamedType(
                    'next', univ.Sequence()))

        first = Node()
        second = Node()
        first['next'] = univ.Sequence()
        second['next'] = univ.Sequence()
        first._componentValues[0] = second
        second._componentValues[0] = first

        try:
            first.seal()
        except PyAsn1Error:
            pass
        else:
            assert 0, 'sealed a circular structure'

        # originals remain usable and unsealed
        assert not first.isSealed and not second.isSealed
        assert first['next'] is second

    def testSchemaObjectFailsToSeal(self):
        class Root(univ.Sequence):
            componentType = namedtype.NamedTypes(
                namedtype.NamedType('a', univ.Integer()))

        try:
            Root().seal()
        except PyAsn1Error:
            pass
        else:
            assert 0, 'sealed a pure schema object'


class SetOfSealTestCase(BaseTestCase):

    def setUp(self):
        BaseTestCase.setUp(self)
        self.value = univ.SetOf(componentType=univ.OctetString())

    def testElementsAndIdentity(self):
        self.value.append('a')
        self.value.append('ab')

        snapshot = self.value.seal()

        assert [bytes(x) for x in snapshot] == [b'a', b'ab']
        assert isinstance(snapshot, univ.SetOf)

    def testOutOfRangeReadDoesNotGrowSnapshot(self):
        self.value.append('a')
        snapshot = self.value.seal()

        assert snapshot.getComponentByPosition(
            1, instantiate=False) is univ.noValue
        assert len(snapshot) == 1

        try:
            snapshot[1]
        except IndexError:
            pass
        else:
            assert 0, 'sealed SetOf grew on out-of-range access'

        assert len(snapshot) == 1

    def testEmptySetOfSeals(self):
        empty = univ.SequenceOf(
            componentType=univ.Integer()).clear().seal()

        assert empty.isSealed
        assert len(empty) == 0
        assert list(empty) == []


class TagsPreservedTestCase(BaseTestCase):

    def testImplicitAndExplicitTagsPreserved(self):
        class Root(univ.Sequence):
            componentType = namedtype.NamedTypes(
                namedtype.NamedType(
                    'implicit',
                    univ.Integer().subtype(implicitTag=tag.Tag(
                        tag.tagClassContext, tag.tagFormatSimple, 0))),
                namedtype.NamedType(
                    'explicit',
                    univ.OctetString().subtype(explicitTag=tag.Tag(
                        tag.tagClassContext, tag.tagFormatSimple, 1))))

        root = Root()
        root.setComponents(5, b'abc')
        snapshot = root.seal()

        assert snapshot['implicit'].tagSet == root['implicit'].tagSet
        assert snapshot['explicit'].tagSet == root['explicit'].tagSet


suite = unittest.TestLoader().loadTestsFromModule(sys.modules[__name__])

if __name__ == '__main__':
    unittest.TextTestRunner(verbosity=2).run(suite)
