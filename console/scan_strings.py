"""Scan page catalog; data such as paths and rule identifiers are never translated."""
KEYS = "title file folder full choose start stop daily save disable off result running done partial cancelled failed scanned flagged skipped info unsupported interrupted manual no_result".split()
ROWS = {
"zh-Hant":"掃描|個別檔案|資料夾（含子資料夾）|全電腦（本機磁碟）|選擇位置…|立即掃描|停止掃描|每日排程（本機時間）|儲存排程|停用排程|未設定排程|最近一次掃描|掃描中|掃描完成|部分項目未能掃描|已停止|掃描失敗|已掃描檔案|命中檔案|略過項目|掃描只會讀取檔案。命中代表需要檢查，不代表已感染；不會自動刪除或隔離。|目前無法設定排程，請檢查背景服務是否已連線。|掃描已中斷|手動掃描|尚無掃描結果。選擇上方範圍後，按「立即掃描」。",
"zh-Hans":"扫描|单个文件|文件夹（含子文件夹）|全电脑（本地磁盘）|选择位置…|立即扫描|停止扫描|每日计划（本地时间）|保存计划|停用计划|未设置计划|最近一次扫描|正在扫描|扫描完成|部分项目未能扫描|已停止|扫描失败|已扫描文件|命中文件|跳过项目|扫描只会读取文件。命中表示需要检查，不代表已感染；不会自动删除或隔离。|目前无法设置计划，请检查后台服务是否已连接。|扫描已中断|手动扫描|暂无扫描结果。选择上方范围后，点击“立即扫描”。",
"en":"Scans|Single file|Folder and subfolders|Computer (local disk)|Choose location…|Scan now|Stop scan|Daily schedule (local time)|Save schedule|Disable schedule|No schedule|Latest scan|Scanning|Complete|Some items were not scanned|Stopped|Scan failed|Files scanned|Files flagged|Items skipped|Read-only detection. A match needs review; nothing is deleted or quarantined.|Scheduling unavailable. Check the daemon connection.|Interrupted|Manual scan|No scan result yet. Choose a scope above, then select Scan now.",
"ja":"スキャン|ファイル|フォルダー（配下を含む）|コンピューター（ローカルディスク）|場所を選択…|今すぐスキャン|停止|毎日の予約（現地時間）|予約を保存|予約を無効化|予約なし|直近のスキャン|スキャン中|完了|未検査の項目あり|停止済み|失敗|検査ファイル|検出ファイル|スキップ項目|読み取り専用です。検出時は確認してください。削除や隔離は行いません。|スケジュールを設定できません。サービスとの接続を確認してください。|中断|手動スキャン|結果はまだありません。上で対象を選び、スキャンを開始してください。",
"ko":"검사|파일 하나|폴더 및 하위 폴더|컴퓨터(로컬 디스크)|위치 선택…|지금 검사|검사 중지|매일 예약(현지 시간)|예약 저장|예약 해제|예약 없음|최근 검사|검사 중|완료|일부 항목을 검사하지 못함|중지됨|검사 실패|검사한 파일|탐지된 파일|건너뛴 항목|읽기 전용 검사입니다. 탐지 항목을 확인하세요. 삭제하거나 격리하지 않습니다.|예약을 설정할 수 없습니다. 서비스 연결을 확인하세요.|중단됨|수동 검사|아직 검사 결과가 없습니다. 위에서 범위를 선택하고 검사를 시작하세요.",
"de":"Scans|Einzelne Datei|Ordner mit Unterordnern|Computer (lokaler Datenträger)|Ort wählen…|Jetzt scannen|Scan stoppen|Täglich (Ortszeit)|Zeitplan speichern|Zeitplan deaktivieren|Kein Zeitplan|Letzter Scan|Scan läuft|Abgeschlossen|Einige Elemente nicht geprüft|Gestoppt|Scan fehlgeschlagen|Geprüfte Dateien|Auffällige Dateien|Übersprungen|Nur Erkennung. Treffer bitte prüfen; nichts wird gelöscht oder in Quarantäne verschoben.|Zeitplanung nicht verfügbar. Verbindung zum Dienst prüfen.|Unterbrochen|Manueller Scan|Noch kein Scanergebnis. Oben einen Bereich wählen und den Scan starten.",
"fr":"Analyses|Un fichier|Dossier et sous-dossiers|Ordinateur (disque local)|Choisir…|Analyser|Arrêter|Chaque jour (heure locale)|Enregistrer|Désactiver|Aucune planification|Dernière analyse|En cours|Terminée|Certains éléments non analysés|Arrêtée|Échec|Fichiers analysés|Fichiers signalés|Éléments ignorés|Lecture seule. Vérifiez les détections ; aucun fichier ne sera supprimé ni mis en quarantaine.|Planification indisponible. Vérifiez la connexion au service.|Interrompue|Analyse manuelle|Aucun résultat pour le moment. Choisissez une cible ci-dessus et lancez une analyse.",
"es":"Análisis|Un archivo|Carpeta y subcarpetas|Equipo (disco local)|Elegir ubicación…|Analizar ahora|Detener|Cada día (hora local)|Guardar horario|Desactivar horario|Sin horario|Último análisis|Analizando|Completado|Quedan elementos sin analizar|Detenido|Error de análisis|Archivos analizados|Archivos señalados|Elementos omitidos|Solo lectura. Revise las coincidencias; no se elimina ni aísla ningún archivo.|Programación no disponible. Compruebe la conexión con el servicio.|Interrumpido|Análisis manual|Aún no hay resultados. Elija un alcance arriba e inicie el análisis.",
"it":"Scansioni|Un file|Cartella e sottocartelle|Computer (disco locale)|Scegli percorso…|Avvia scansione|Interrompi|Ogni giorno (ora locale)|Salva orario|Disattiva|Nessuna pianificazione|Ultima scansione|In corso|Completata|Alcuni elementi non analizzati|Fermata|Scansione fallita|File analizzati|File segnalati|Elementi esclusi|Sola lettura. Verifica le segnalazioni; nessun file viene eliminato o isolato.|Pianificazione non disponibile. Verificare la connessione al servizio.|Interrotta|Scansione manuale|Nessun risultato disponibile. Scegli un ambito qui sopra e avvia una scansione.",
"pt-BR":"Verificações|Um arquivo|Pasta e subpastas|Computador (disco local)|Escolher local…|Verificar agora|Parar|Diariamente (hora local)|Salvar horário|Desativar|Sem agendamento|Última verificação|Verificando|Concluída|Alguns itens não verificados|Parada|Falha|Arquivos verificados|Arquivos sinalizados|Itens ignorados|Somente leitura. Revise as detecções; nenhum arquivo é apagado ou isolado.|Agendamento indisponível. Verifique a conexão com o serviço.|Interrompida|Verificação manual|Ainda não há resultado. Escolha o que verificar acima e inicie a verificação.",
"nl":"Scans|Eén bestand|Map en submappen|Computer (lokale schijf)|Locatie kiezen…|Nu scannen|Scan stoppen|Dagelijks (lokale tijd)|Schema opslaan|Uitschakelen|Geen schema|Laatste scan|Bezig|Voltooid|Niet alles is gescand|Gestopt|Scan mislukt|Gescande bestanden|Gemarkeerde bestanden|Overgeslagen|Alleen detectie. Beoordeel treffers; er wordt niets verwijderd of in quarantaine geplaatst.|Planning niet beschikbaar. Controleer de verbinding met de service.|Onderbroken|Handmatige scan|Nog geen scanresultaat. Kies hierboven wat je wilt scannen en start de scan.",
"pl":"Skanowanie|Jeden plik|Folder z podfolderami|Komputer (dysk lokalny)|Wybierz miejsce…|Skanuj teraz|Zatrzymaj|Codziennie (czas lokalny)|Zapisz plan|Wyłącz plan|Brak planu|Ostatnie skanowanie|Skanowanie w toku|Ukończono|Nie wszystkie elementy sprawdzone|Zatrzymano|Błąd skanowania|Sprawdzone pliki|Oznaczone pliki|Pominięte elementy|Tylko odczyt. Sprawdź wykrycia; pliki nie są usuwane ani przenoszone do kwarantanny.|Harmonogram jest niedostępny. Sprawdź połączenie z usługą.|Przerwano|Skanowanie ręczne|Brak wyniku. Wybierz zakres powyżej i uruchom skanowanie.",
"sv":"Skanning|En fil|Mapp och undermappar|Dator (lokal disk)|Välj plats…|Skanna nu|Stoppa|Dagligen (lokal tid)|Spara schema|Inaktivera|Inget schema|Senaste skanning|Skannar|Klar|Vissa objekt skannades inte|Stoppad|Misslyckades|Skannade filer|Flaggade filer|Överhoppade objekt|Endast läsning. Granska träffar; inga filer tas bort eller sätts i karantän.|Schemaläggning är inte tillgänglig. Kontrollera anslutningen till tjänsten.|Avbruten|Manuell skanning|Inget skanningsresultat ännu. Välj omfattning ovan och starta skanningen.",
"tr":"Taramalar|Tek dosya|Klasör ve alt klasörler|Bilgisayar (yerel disk)|Konum seç…|Şimdi tara|Durdur|Her gün (yerel saat)|Planı kaydet|Planı kapat|Plan yok|Son tarama|Taranıyor|Tamamlandı|Bazı öğeler taranmadı|Durduruldu|Tarama başarısız|Taranan dosya|İşaretlenen dosya|Atlanan öğe|Salt okunur. Eşleşmeleri inceleyin; hiçbir dosya silinmez veya karantinaya alınmaz.|Zamanlama kullanılamıyor. Hizmet bağlantısını kontrol edin.|Kesildi|Elle tarama|Henüz tarama sonucu yok. Yukarıdan kapsamı seçip taramayı başlatın.",
"uk":"Сканування|Один файл|Тека з підтеками|Комп’ютер (локальний диск)|Вибрати місце…|Сканувати зараз|Зупинити|Щодня (місцевий час)|Зберегти розклад|Вимкнути|Розклад не задано|Останнє сканування|Триває сканування|Завершено|Деякі об’єкти не перевірено|Зупинено|Помилка|Перевірені файли|Позначені файли|Пропущені об’єкти|Лише читання. Перевірте збіги; файли не видаляються й не переміщуються в карантин.|Планування недоступне. Перевірте з’єднання зі службою.|Перервано|Ручне сканування|Результату ще немає. Виберіть область вище та почніть сканування.",
"id":"Pemindaian|Satu berkas|Folder dan subfolder|Komputer (disk lokal)|Pilih lokasi…|Pindai sekarang|Hentikan|Setiap hari (waktu lokal)|Simpan jadwal|Nonaktifkan|Tanpa jadwal|Pemindaian terakhir|Memindai|Selesai|Sebagian item tidak dipindai|Dihentikan|Pemindaian gagal|Berkas dipindai|Berkas ditandai|Item dilewati|Hanya baca. Tinjau hasil deteksi; tidak ada berkas yang dihapus atau dikarantina.|Penjadwalan tidak tersedia. Periksa koneksi ke layanan.|Terputus|Pemindaian manual|Belum ada hasil. Pilih cakupan di atas, lalu mulai pemindaian.",
}
SCAN = {k: dict(zip(KEYS, row.split("|"), strict=True)) for k, row in ROWS.items()}

# Compact schedule editor; ISO weekday 1=Monday, 7=Sunday. Times use UTC.
_EXTRA = {
"en":"Quick scan|Schedule|Daily|Weekly|Skip missed run|Run once if missed|Monday = 1|Last run",
"zh-Hant":"快速掃描|排程|每日|每週|錯過就略過|錯過後補掃一次|週一為 1|上次執行",
"zh-Hans":"快速扫描|计划|每天|每周|错过则跳过|错过后补扫一次|周一为 1|上次运行",
"ja":"クイックスキャン|予約|毎日|毎週|未実行分はスキップ|未実行なら一度実行|月曜＝1|前回",
"ko":"빠른 검사|예약|매일|매주|놓친 검사 건너뛰기|누락 시 한 번 실행|월요일 = 1|최근 실행",
"de":"Schnellscan|Zeitplan|Täglich|Wöchentlich|Verpasste auslassen|Einmal nachholen|Montag = 1|Letzter Lauf",
"fr":"Analyse rapide|Planification|Chaque jour|Chaque semaine|Ignorer si manquée|Rattraper une fois|Lundi = 1|Dernière exécution",
"es":"Análisis rápido|Programación|Diario|Semanal|Omitir si se pierde|Recuperar una vez|Lunes = 1|Última ejecución",
"it":"Scansione rapida|Pianificazione|Giornaliera|Settimanale|Salta se persa|Recupera una volta|Lunedì = 1|Ultima esecuzione",
"pt-BR":"Verificação rápida|Agendamento|Diário|Semanal|Ignorar se perdido|Compensar uma vez|Segunda = 1|Última execução",
"nl":"Snelle scan|Schema|Dagelijks|Wekelijks|Gemiste overslaan|Eenmaal inhalen|Maandag = 1|Laatste uitvoering",
"pl":"Szybkie skanowanie|Harmonogram|Codziennie|Co tydzień|Pomiń zaległe|Nadrób raz|Poniedziałek = 1|Ostatnie uruchomienie",
"sv":"Snabbskanning|Schema|Dagligen|Varje vecka|Hoppa över missad|Kör ikapp en gång|Måndag = 1|Senaste körning",
"tr":"Hızlı tarama|Zamanlama|Her gün|Her hafta|Kaçırılanı atla|Bir kez telafi et|Pazartesi = 1|Son çalışma",
"uk":"Швидке сканування|Розклад|Щодня|Щотижня|Пропустити пропущене|Надолужити раз|Понеділок = 1|Останній запуск",
"id":"Pemindaian cepat|Jadwal|Harian|Mingguan|Lewati jika terlewat|Susulkan sekali|Senin = 1|Terakhir berjalan"}
for _lang, _row in _EXTRA.items():
    SCAN[_lang].update(zip("quick schedule day week skip delay monday last".split(), _row.split("|"), strict=True))

REVIEW_ONLY = {
"en":"Quarantine is not authorized for this location. You can keep the original and record your decision.",
"zh-Hant":"此位置未獲隔離授權。你可以保留原檔，並記錄這次決定。",
"zh-Hans":"此位置没有隔离授权。你可以保留原文件，并记录这次决定。",
"ja":"この場所は隔離の対象外です。元のファイルを残し、判断を記録できます。",
"ko":"이 위치는 격리 권한이 없습니다. 원본을 유지하고 결정을 기록할 수 있습니다.",
"de":"Dieser Ort ist nicht zur Quarantäne freigegeben. Sie können das Original behalten und die Entscheidung protokollieren.",
"fr":"La quarantaine n’est pas autorisée ici. Vous pouvez conserver l’original et consigner votre décision.",
"es":"No se autoriza la cuarentena en esta ubicación. Puede conservar el original y registrar su decisión.",
"it":"La quarantena non è autorizzata qui. Puoi conservare l’originale e registrare la decisione.",
"pt-BR":"A quarentena não está autorizada aqui. Você pode manter o original e registrar a decisão.",
"nl":"Quarantaine is hier niet toegestaan. U kunt het origineel behouden en uw besluit vastleggen.",
"pl":"Kwarantanna nie jest tu dozwolona. Możesz zachować oryginał i zapisać decyzję.",
"sv":"Karantän är inte tillåten här. Du kan behålla originalet och registrera ditt beslut.",
"tr":"Bu konumda karantinaya izin verilmiyor. Özgün dosyayı koruyup kararınızı kaydedebilirsiniz.",
"uk":"Карантин у цьому місці не дозволено. Ви можете зберегти оригінал і записати своє рішення.",
"id":"Karantina tidak diizinkan di lokasi ini. Anda dapat menyimpan berkas asli dan mencatat keputusan."}

ENABLE = dict(zip(("en","zh-Hant","zh-Hans","ja","ko","de","fr","es","it","pt-BR","nl","pl","sv","tr","uk","id"),
                  ("Enable schedule","啟用排程","启用计划","予約を有効化","예약 활성화","Aktivieren","Activer","Activar","Attiva","Ativar","Inschakelen","Włącz","Aktivera","Etkinleştir","Увімкнути","Aktifkan"), strict=True))
