// MySQL uçtan uca test istemcisi.
//
// Gerçek bir MySQL istemcisiyle (go-sql-driver) VeriKalkanı proxy'sine bağlanır,
// customers tablosunu çeker ve yazdırır. Proxy MySQL adaptörü doğru çalışıyorsa
// hassas veriler maskeli gelir.
//
// interpolateParams=true -> argümansız sorgular COM_QUERY (text protocol) ile
// gider (prepared/binary değil), bu da adaptörün beklediği biçimdir.
//
// Çalıştırma (proxy 6433'te MySQL moduna bakar):
//
//	VK_TARGET=127.0.0.1:6433 go run ./cmd/mysqltest
//	VK_TARGET=127.0.0.1:3306 go run ./cmd/mysqltest   # doğrudan DB (maskesiz)
package main

import (
	"database/sql"
	"fmt"
	"log"
	"os"
	"strings"

	_ "github.com/go-sql-driver/mysql"
)

func main() {
	target := getenv("VK_TARGET", "127.0.0.1:6433")
	dsn := fmt.Sprintf("demo:demo@tcp(%s)/demo?interpolateParams=true&charset=utf8mb4", target)

	db, err := sql.Open("mysql", dsn)
	if err != nil {
		log.Fatalf("açılış hatası: %v", err)
	}
	defer db.Close()

	rows, err := db.Query("SELECT full_name, tc_kimlik, credit_card, phone, email FROM customers ORDER BY id")
	if err != nil {
		log.Fatalf("sorgu hatası: %v", err)
	}
	defer rows.Close()

	fmt.Printf("✅ %s üzerinden MySQL'e bağlanıldı.\n\n", target)
	fmt.Printf("%-15s %-12s %-19s %-12s %s\n", "AD", "TC KİMLİK", "KREDİ KARTI", "TELEFON", "E-POSTA")
	fmt.Println(strings.Repeat("-", 78))

	count := 0
	for rows.Next() {
		var name, tc, card, phone, email string
		if err := rows.Scan(&name, &tc, &card, &phone, &email); err != nil {
			log.Fatalf("scan hatası: %v", err)
		}
		fmt.Printf("%-15s %-12s %-19s %-12s %s\n", name, tc, card, phone, email)
		count++
	}
	if err := rows.Err(); err != nil {
		log.Fatalf("satır hatası: %v", err)
	}

	fmt.Printf("\n✔ %d satır alındı.\n", count)
	fmt.Println("ℹ  Bu istemci AÇIK veri çektiğini sanıyor; proxy PII'yı şeffafça maskeliyor.")
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
