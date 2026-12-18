"""Тонкий агент: событие хука -> сообщение канала без кода клавиши."""
from keyauth.agent import ThinAgent
from keyauth.events import KeyEvent
from keyauth.keyclasses import KeyClass
from keyauth.protocol.messages import KeyMsg
from keyauth.platform_.fakes import FakeKeyboardHook


def test_agent_forwards_class_direction_injected_and_ticks():
    hook = FakeKeyboardHook()
    sent = []
    agent = ThinAgent(hook, sent.append)
    agent.start()
    hook.emit(KeyEvent(KeyClass.RIGHT_HOME, True, 1234.0, injected=True))  # t — тики
    msg = KeyMsg.unpack(sent[0])
    assert msg.class_id == int(KeyClass.RIGHT_HOME)
    assert msg.is_down and msg.injected and msg.t_ticks == 1234


def test_agent_stop_stops_hook():
    hook = FakeKeyboardHook()
    agent = ThinAgent(hook, lambda b: None)
    agent.start()
    assert hook.running
    agent.stop()
    assert not hook.running
