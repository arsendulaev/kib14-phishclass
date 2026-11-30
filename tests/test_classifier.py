import unittest

from classifier import analyze_message, classify_locally, inspect_delivery
from triage import ENTERED, OPENED, RECEIVED, response_steps


# Учебные сообщения. Адреса с доменом .test разбираются только как строки.
CASES = [
    ("Просьба в письме", "В сообщении просят: «Введите пароль».", "", {"credential_phishing"}),
    ("Просьба через QR", "Отсканируйте QR-код и введите пароль.", "", {"qr_phishing", "credential_phishing"}),
    ("SVG с запросом входа", "Во вложении check.svg. Введите пароль.", "", {"svg_attachment", "credential_phishing"}),
    ("Изменение реквизитов", "Re: Счёт за июнь\nУ нас новые реквизиты.", "", {"thread_hijacking"}),
    ("Ответ с запросом кода", "Тема: Re: Встреча\nСообщите код входа.", "", {"thread_hijacking", "credential_phishing"}),
    ("Имя в URL", "", "https://archive@files.example.test/agenda", {"masked_url"}),
    ("Страница входа", "", "http://example.test/login", {"credential_phishing"}),
    ("Сообщение специалиста", "Зафиксирован перехват активной сессии.", "", {"reverse_proxy"}),
    ("Переданный пароль", "Я уже ввёл пароль на поддельной странице.", "", {"credential_phishing"}),
    ("QR с заменой реквизитов", "В письме QR-код для оплаты и новые реквизиты.", "", {"qr_phishing"}),
]

CONTROLS = [
    ("Билет", "Ваш билет на лекцию готов. QR-код на билете понадобится при входе в аудиторию.", ""),
    ("Логотип", "В приложении логотип кафедры logo.svg.", ""),
    ("Напоминание", "Никогда не вводите пароль по ссылке из письма.", ""),
    ("Расписание", "Re: Расписание\nВстречаемся в аудитории 301.", ""),
    ("Обычная ссылка", "", "https://example.test/news"),
    ("Техническая лекция", "На семинаре обсудим обратный прокси.", ""),
]


class ClassificationTests(unittest.TestCase):
    def test_expected_techniques(self):
        for name, email, url, expected in CASES:
            with self.subTest(name=name):
                self.assertEqual(set(classify_locally(email, url)), expected)

    def test_neutral_messages(self):
        for name, email, url in CONTROLS:
            with self.subTest(name=name):
                self.assertEqual(classify_locally(email, url), [])

    def test_vector_is_independent_of_risk(self):
        vectors, evidence = inspect_delivery(CONTROLS[0][1], "")
        self.assertEqual(vectors, ["QR-код"])
        self.assertTrue(evidence)

    def test_svg_link_is_a_link(self):
        vectors, _ = inspect_delivery("", "https://example.test/logo.svg")
        self.assertEqual(vectors, ["Ссылка"])

    def test_invalid_url_is_not_a_delivery_vector(self):
        self.assertEqual(inspect_delivery("", "не адрес"), ([], []))

    def test_reported_exposure(self):
        case = analyze_message("Я уже ввёл пароль на поддельной странице.", "")
        self.assertTrue(case.disclosed)
        self.assertEqual(case.source, "Локальный анализ")

    def test_checklist_changes_with_exposure(self):
        techniques = analyze_message("Отсканируйте QR-код и введите пароль.", "").techniques
        self.assertIn("закрытыми", response_steps(techniques, RECEIVED)[0])
        self.assertIn("Прекратите", response_steps(techniques, OPENED)[0])
        self.assertIn("смените", response_steps([], ENTERED)[0])
        self.assertIn("сеансы", response_steps([], ENTERED)[1])
        self.assertIn("Уточните", response_steps(techniques, None)[0])


if __name__ == "__main__":
    unittest.main()
