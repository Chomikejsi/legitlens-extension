# LegitLens

Rozszerzenie Chrome/Edge, które skanuje aktualnie otwartą stronę i pokazuje sygnały zaufania oraz ryzyka.

Skaner najpierw rozpoznaje kontekst strony, więc portfolio, blog, karta produktu, checkout i ekran logowania nie są oceniane tymi samymi zasadami. Lokalna warstwa inteligentnej oceny ponownie sprawdza wynik, ogranicza fałszywe alarmy i podsumowuje najważniejsze ryzyka bez wymagania zewnętrznych aplikacji ani kluczy API.

## Co sprawdza

Skaner jest podzielony na niezależne moduły:

- `technicalSignals`
- `companyTrustSignals`
- `ecommerceSignals`
- `contentSignals`
- `uiSignals`
- `reviewSignals`
- `formSignals`

Każdy sygnał zawiera:

- `id`
- `category`
- `type`
- `severity`
- `scoreImpact`
- `title`
- `shortExplanation`
- `evidence`
- `selector`
- `confidence`
- `recommendation`

## Instalacja lokalna

1. Otwórz Chrome albo Edge.
2. Wejdź na `chrome://extensions` albo `edge://extensions`.
3. Włącz tryb dewelopera.
4. Kliknij `Load unpacked` / `Załaduj rozpakowane`.
5. Wybierz ten folder:

```text
legitlens-extension
```

## Użycie

1. Otwórz dowolną stronę internetową.
2. Kliknij ikonę rozszerzenia LegitLens.
3. Kliknij `Skanuj`.
4. Sprawdź wykryty kontekst, końcowy wynik, najważniejsze sygnały i lokalną inteligentną ocenę.

## Lokalna inteligentna ocena

Inteligentna ocena działa wewnątrz rozszerzenia. Nie wymaga OpenAI, Ollamy, serwera ani żadnej zewnętrznej aplikacji.

Porównuje:

- wykryty typ strony,
- domenę i stan HTTPS,
- formularze oraz pola wrażliwe,
- ryzyko linków,
- sygnały zaufania w e-commerce,
- krytyczne sygnały bezpieczeństwa,
- prawdopodobne fałszywe alarmy, np. wielkie litery w nawigacji portalu informacyjnego.

Główny wynik widoczny w popupie to wynik po korekcie lokalnej inteligentnej oceny.

## Opcjonalna ocena AI

Zewnętrzna ocena AI jest opcjonalna i przydatna głównie do developmentu albo prezentacji. Używa lokalnego proxy, żeby klucz API nie trafił do kodu rozszerzenia przeglądarki.

1. Skopiuj `.env.example` do `.env`.
2. Wpisz klucz OpenAI w `.env`:

```text
OPENAI_API_KEY=twoj-openai-api-key
OPENAI_MODEL=gpt-5-mini
AI_PROXY_PORT=8787
```

3. Uruchom lokalne proxy AI:

```bash
npm run ai
```

4. Przeładuj rozszerzenie w `chrome://extensions`.
5. Otwórz stronę i kliknij `Skanuj`.

Rozszerzenie działa również bez oceny AI. Gdy proxy jest uruchomione, popup może poprosić AI o interpretację lokalnego skanu, ograniczenie fałszywych alarmów i wyjaśnienie realnych ryzyk.

## Ważne ograniczenie

LegitLens nie udowadnia, że strona jest bezpieczna. Pokazuje widoczne sygnały zaufania i ryzyka, żeby użytkownik wiedział, co sprawdzić przed logowaniem, płatnością albo podaniem danych.
