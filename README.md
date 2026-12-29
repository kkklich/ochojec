# Ochojec – Tramwaj na południe

## Otwieranie mapy

1. Rozpakuj cały ZIP z zaufanego źródła i otwórz `index.html` w aktualnej przeglądarce.
2. Wskaż folder `dane` obok pliku HTML. Przeglądarka może nazwać tę czynność przesyłaniem plików. Przy otwarciu z dysku aplikacja czyta je lokalnie.
3. Wpisz login i hasło. Po zakończeniu pracy wybierz **Zablokuj mapę**.

Przy otwarciu przez HTTPS aplikacja pobiera kafelki automatycznie z tego samego serwera. Dostawca hostingu może rejestrować te żądania. Formularz nie wysyła loginu ani hasła.

Mapa blokuje się także po 15 minutach bezczynności i przy opuszczeniu strony. Blokada usuwa widok mapy i unieważnia tymczasowe adresy plików. Osobno zamknij dokumenty już otwarte w innych kartach. Pobrane kopie pozostają na dysku.

## Co chroni dane

Login i hasło służą do wyprowadzenia lokalnego klucza przez PBKDF2-HMAC-SHA-256 (600 000 iteracji). AES-256-GCM sprawdza autentyczność mapy i każdego kafelka z uwzględnieniem jego identyfikatora. Pliki `dane/*.js` zachowały stary format. Aplikacja odczytuje je jako tekst i odrzuca dodatkowy kod.

Każdy, kto ma kopię pakietu, może sprawdzać hasła offline. Używaj długiego, unikalnego hasła z generatora i przekazuj je osobno. Chroń także sam plik HTML. Kto może go podmienić, może zmienić formularz logowania.

Przy ograniczonym dostępie online wymagaj uwierzytelnienia na serwerze przed wydaniem HTML i całego katalogu `dane`. Zabezpiecz również repozytorium i archiwa. Do zmiany hasła potrzeba ponownego zaszyfrowania całego pakietu. Wcześniejsze kopie pozostaną dostępne ze starym hasłem.

## Indeksowanie

Strona zawiera znacznik `noindex`. Plik `robots.txt` pozwala Googlebotowi pobrać stronę logowania, żeby odczytał ten znacznik. Pozostałym robotom, w tym botom AI, zabrania pobierania całej witryny. Reguły obowiązują tylko roboty, które je respektują.

Konfiguracja zakłada, że mapa zajmuje całą domenę lub subdomenę. Plik musi być dostępny pod adresem `/robots.txt`. Jeśli mapa działa w podkatalogu, np. `/ochojec/`, dostosuj ścieżki do tego prefiksu i połącz reguły z głównym plikiem hosta, aby nie objęły innych stron.

## Testy

W katalogu projektu uruchom `node tests/login.test.mjs` (Node.js 22, bez dodatkowych pakietów). Testy sprawdzają strukturę plików oraz działanie logowania na sztucznej mapie z losowym hasłem. Po zmianie skryptu w HTML zaktualizuj skrót SHA-256 w `script-src` zgodnie z wartością wskazaną przez pierwszy test.
