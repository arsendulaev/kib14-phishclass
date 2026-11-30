import os
import unittest
from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from triage import ENTERED, RECEIVED


APP = Path(__file__).resolve().parents[1] / "app.py"
TICKET = "Ваш билет на лекцию готов. QR-код на билете понадобится при входе в аудиторию."
REQUEST = "В сообщении просят: «Отсканируйте QR-код и введите пароль для подтверждения аккаунта»."


class FormTests(unittest.TestCase):
    def setUp(self):
        with patch.dict(os.environ, {"OPENAI_API_KEY": ""}):
            self.app = AppTest.from_file(str(APP)).run()
        self.assertFalse(self.app.exception)

    def submit(self, message, stage):
        self.app.text_area[0].set_value(message)
        self.app.radio[0].set_value(stage)
        self.app.button[0].click().run()
        self.assertFalse(self.app.exception)

    @patch.dict(os.environ, {"OPENAI_API_KEY": ""})
    def test_response_changes_after_password_entry(self):
        self.submit(TICKET, RECEIVED)
        self.assertIn("мало признаков", self.app.info[0].value)
        self.submit(REQUEST, RECEIVED)
        self.assertIn("закрытыми", self.app.checkbox[0].label)
        rendered = [part.value for part in self.app.markdown]
        self.assertIn("**Фишинг через QR-код**", rendered)
        self.assertIn("**Кража учётных данных**", rendered)
        self.app.checkbox[0].check().run()
        self.assertTrue(self.app.checkbox[0].value)
        self.submit(REQUEST, ENTERED)
        self.assertIn("смените", self.app.checkbox[0].label)
        self.assertFalse(self.app.checkbox[0].value)
        self.submit("", RECEIVED)
        self.assertTrue(self.app.warning)
        self.assertFalse(self.app.checkbox)

    @patch.dict(os.environ, {"OPENAI_API_KEY": ""})
    def test_unselected_stage(self):
        self.submit("Я уже ввёл пароль на поддельной странице.", None)
        self.assertIn("смените", self.app.checkbox[0].label)
        self.submit("Встреча завтра в 14 часов.", None)
        self.assertIn("Уточните", self.app.checkbox[0].label)

    @patch.dict(os.environ, {"OPENAI_API_KEY": "test-only"})
    @patch("classifier.classify_with_gpt", side_effect=ValueError("test response"))
    def test_external_analysis_requires_opt_in(self, external_call):
        self.app.run()
        self.submit(REQUEST, RECEIVED)
        external_call.assert_not_called()
        self.app.checkbox[0].check()
        self.app.button[0].click().run()
        self.assertFalse(self.app.exception)
        external_call.assert_called_once()
        self.assertTrue(any("недоступен" in caption.value for caption in self.app.caption))
