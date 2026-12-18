"""Тесты слоя приватности 1: отображение клавиши в класс."""
from keyauth.keyclasses import (
    CLASS_COUNT,
    KeyClass,
    char_to_vk,
    classify_char,
    classify_vk,
)


def test_class_count_is_twelve():
    # Решение от 19.09.2026: цифры — отдельный класс; всего 12 классов.
    assert CLASS_COUNT == 12


def test_class_ids_in_range():
    # Служба отбрасывает сообщения с классом вне диапазона (слой приватности 1).
    for kc in KeyClass:
        assert 0 <= int(kc) < CLASS_COUNT


def test_vk_letters_map_to_hand_zone_rows():
    assert classify_vk(ord("Q")) is KeyClass.LEFT_TOP
    assert classify_vk(ord("P")) is KeyClass.RIGHT_TOP
    assert classify_vk(ord("A")) is KeyClass.LEFT_HOME
    assert classify_vk(ord("H")) is KeyClass.RIGHT_HOME
    assert classify_vk(ord("Z")) is KeyClass.LEFT_BOTTOM
    assert classify_vk(ord("M")) is KeyClass.RIGHT_BOTTOM


def test_vk_oem_keys_of_russian_layout():
    # Решение 28.10.2026: класс OEM-клавиш — по физическому положению.
    assert classify_vk(0xBA) is KeyClass.RIGHT_HOME      # ; -> ж
    assert classify_vk(0xBC) is KeyClass.RIGHT_BOTTOM    # , -> б
    assert classify_vk(0xBE) is KeyClass.RIGHT_BOTTOM    # . -> ю
    assert classify_vk(0xC0) is KeyClass.LEFT_TOP        # ` -> ё
    assert classify_vk(0xDB) is KeyClass.RIGHT_TOP       # [ -> х
    assert classify_vk(0xDD) is KeyClass.RIGHT_TOP       # ] -> ъ
    assert classify_vk(0xDE) is KeyClass.RIGHT_HOME      # ' -> э
    assert classify_vk(0xBF) is KeyClass.OTHER           # "/?" — пунктуация


def test_vk_special_keys():
    assert classify_vk(0x20) is KeyClass.SPACE            # VK_SPACE
    assert classify_vk(0x08) is KeyClass.BACKSPACE_DELETE  # VK_BACK
    assert classify_vk(0x2E) is KeyClass.BACKSPACE_DELETE  # VK_DELETE
    assert classify_vk(0x0D) is KeyClass.ENTER             # VK_RETURN
    assert classify_vk(0x10) is KeyClass.MODIFIER          # VK_SHIFT
    assert classify_vk(0x14) is KeyClass.MODIFIER          # VK_CAPITAL (CapsLock)


def test_vk_digits_row_and_numpad():
    assert classify_vk(ord("0")) is KeyClass.DIGIT
    assert classify_vk(ord("9")) is KeyClass.DIGIT
    assert classify_vk(0x60) is KeyClass.DIGIT   # VK_NUMPAD0
    assert classify_vk(0x69) is KeyClass.DIGIT   # VK_NUMPAD9


def test_vk_unknown_is_other():
    assert classify_vk(0xBF) is KeyClass.OTHER   # VK_OEM_2 ("/?")
    assert classify_vk(0x70) is KeyClass.OTHER   # VK_F1


def test_classify_char():
    assert classify_char("a") is KeyClass.LEFT_HOME
    assert classify_char("h") is KeyClass.RIGHT_HOME
    assert classify_char("1") is KeyClass.DIGIT
    assert classify_char(" ") is KeyClass.SPACE
    # Пунктуация и символы национальных раскладок — в класс «прочее».
    assert classify_char("/") is KeyClass.OTHER
    assert classify_char("ы") is KeyClass.OTHER


def test_char_to_vk():
    assert char_to_vk("q") == ord("Q")
    assert char_to_vk("5") == 0x35
    assert char_to_vk(" ") == 0x20
    assert char_to_vk("\n") == 0x0D
    assert char_to_vk("\b") == 0x08
    assert char_to_vk("!") is None       # не ASCII-буква/цифра
    assert char_to_vk("ab") is None      # длина != 1
