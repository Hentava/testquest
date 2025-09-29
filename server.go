package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"sync/atomic"
	"time"
)

type Packet struct {
	Number    uint32    `json:"number"`
	Timestamp time.Time `json:"timestamp"`
	Data      []byte    `json:"data"`
	Checksum  []byte    `json:"checksum"`
}

type Ack struct {
	Number   uint32 `json:"number"`
	Success  bool   `json:"success"`
	Checksum []byte `json:"checksum,omitempty"`
}

type UDPPacket struct {
	Data       []byte
	ClientAddr *net.UDPAddr
	Size       int
	ReceivedAt time.Time
}

type Stats struct {
	PacketsReceived int64
	ErrorCount      int64
	LastPrintTime   time.Time
}

func main() {
	addr := ":8080"

	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		log.Fatal(err)
	}

	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()

	fmt.Printf("UDP сервер запущен на %s\n", addr)
	fmt.Printf("Ожидание пакетов...\n")

	// Создаем каналы для коммуникации
	packetCh := make(chan UDPPacket, 1000) // Буферизованный канал для пакетов
	errorCh := make(chan error, 100)       // Канал для ошибок
	done := make(chan struct{})            // Канал для сигнала остановки

	var stats Stats
	stats.LastPrintTime = time.Now()

	// Запускаем горутины
	go packetReader(conn, packetCh, errorCh, done, &stats)
	go startWorkers(conn, packetCh, &stats, 10) // 10 воркеров
	go errorHandler(errorCh, &stats)
	go statsPrinter(&stats, done)

	// Ожидаем сигнала завершения (Ctrl+C)
	fmt.Println("Сервер запущен. Нажмите Ctrl+C для остановки.")
	<-done
	fmt.Println("Завершение работы сервера...")
}

// packetReader читает пакеты из UDP-соединения
func packetReader(conn *net.UDPConn, packetCh chan<- UDPPacket, errorCh chan<- error, done chan struct{}, stats *Stats) {
	buffer := make([]byte, 65535)

	for {
		select {
		case <-done:
			log.Println("Останавливаем чтение пакетов")
			return
		default:
			n, clientAddr, err := conn.ReadFromUDP(buffer)
			if err != nil {
				select {
				case errorCh <- err:
					// Ошибка отправлена в канал ошибок
				case <-done:
					return
				default:
					// Если канал ошибок заполнен, логируем и продолжаем
					log.Printf("Ошибка чтения (канал переполнен): %v", err)
				}
				continue
			}

			// Атомарно увеличиваем счетчик
			atomic.AddInt64(&stats.PacketsReceived, 1)

			// Создаем копию данных для безопасной передачи
			dataCopy := make([]byte, n)
			copy(dataCopy, buffer[:n])

			// Создаем пакет для обработки
			packet := UDPPacket{
				Data:       dataCopy,
				ClientAddr: clientAddr,
				Size:       n,
				ReceivedAt: time.Now(),
			}

			// Отправляем пакет в канал для обработки
			select {
			case packetCh <- packet:
				// Пакет успешно отправлен в канал
			case <-done:
				return
			default:
				// Если канал переполнен, логируем потерю пакета
				atomic.AddInt64(&stats.ErrorCount, 1)
				log.Printf("Канал переполнен, пакет потерян")
			}
		}
	}
}

// startWorkers запускает пул воркеров для обработки пакетов
func startWorkers(conn *net.UDPConn, packetCh <-chan UDPPacket, stats *Stats, numWorkers int) {
	for i := 0; i < numWorkers; i++ {
		go worker(i, conn, packetCh, stats)
	}
}

// worker обрабатывает пакеты из канала
func worker(id int, conn *net.UDPConn, packetCh <-chan UDPPacket, stats *Stats) {
	log.Printf("Воркер %d запущен", id)

	for packet := range packetCh {
		processPacket(conn, packet, id, stats)
	}

	log.Printf("Воркер %d завершил работу", id)
}

// processPacket обрабатывает отдельный пакет
func processPacket(conn *net.UDPConn, udpPacket UDPPacket, id int, stats *Stats) {
	defer func() {
		if r := recover(); r != nil {
			atomic.AddInt64(&stats.ErrorCount, 1)
			log.Printf("Паника при обработке пакета: %v", r)
		}
	}()

	// Проверяем минимальный размер пакета
	if udpPacket.Size < 45 {
		sendErrorAck(conn, udpPacket.ClientAddr, 0, "packet too small")
		return
	}

	// Пытаемся разобрать JSON
	var packet Packet
	err := json.Unmarshal(udpPacket.Data, &packet)
	if err != nil {
		atomic.AddInt64(&stats.ErrorCount, 1)
		packetNumber := extractPacketNumber(udpPacket.Data)
		sendErrorAck(conn, udpPacket.ClientAddr, packetNumber, "invalid json")
		return
	}

	// Валидация полей пакета
	if packet.Number == 0 {
		sendErrorAck(conn, udpPacket.ClientAddr, 0, "invalid packet number")
		atomic.AddInt64(&stats.ErrorCount, 1)
		return
	}

	if packet.Timestamp.IsZero() {
		sendErrorAck(conn, udpPacket.ClientAddr, packet.Number, "invalid timestamp")
		atomic.AddInt64(&stats.ErrorCount, 1)
		return
	}

	if packet.Checksum == nil || len(packet.Checksum) != sha256.Size {
		sendErrorAck(conn, udpPacket.ClientAddr, packet.Number, "invalid checksum")
		atomic.AddInt64(&stats.ErrorCount, 1)
		return
	}

	// Проверка контрольной суммы
	expectedChecksum := calculateChecksum(packet.Number, packet.Timestamp, packet.Data)
	integrityOK := compareChecksums(expectedChecksum, packet.Checksum)

	// Отправка подтверждения
	sendAck(conn, udpPacket.ClientAddr, packet.Number, integrityOK, expectedChecksum)

	// Вычисляем задержку
	delay := udpPacket.ReceivedAt.Sub(packet.Timestamp)
	if delay < 0 {
		delay = 0
	}

	// Получаем текущие значения счетчиков
	packetCount := atomic.LoadInt64(&stats.PacketsReceived)

	// Вывод информации о пакете
	fmt.Printf("[%05d] П№%d | От: %s | Пол: %s | Зад: %v | Цел: %t | Воркер: %d\n",
		packetCount,
		packet.Number,
		packet.Timestamp.Format("15:04:05.000"),
		udpPacket.ReceivedAt.Format("15:04:05.000"),
		delay,
		integrityOK,
		id) // Показываем номер воркера для отладки
}

// errorHandler обрабатывает ошибки из канала ошибок
func errorHandler(errorCh <-chan error, stats *Stats) {
	for err := range errorCh {
		atomic.AddInt64(&stats.ErrorCount, 1)
		log.Printf("Ошибка: %v", err)
	}
}

// statsPrinter периодически выводит статистику
func statsPrinter(stats *Stats, done chan struct{}) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			packetCount := atomic.LoadInt64(&stats.PacketsReceived)
			errorCount := atomic.LoadInt64(&stats.ErrorCount)

			var errorRate float64
			if packetCount > 0 {
				errorRate = float64(errorCount) / float64(packetCount) * 100
			}

			fmt.Printf("=== Статистика: обработано %d пакетов, ошибок: %d (%.2f%%) ===\n",
				packetCount, errorCount, errorRate)

			// Сбрасываем счетчики каждые 5 минут для долгосрочной статистики
			if time.Since(stats.LastPrintTime) > 5*time.Minute {
				stats.LastPrintTime = time.Now()
			}
		case <-done:
			return
		}
	}
}

// extractPacketNumber пытается извлечь номер пакета из сырых JSON данных
func extractPacketNumber(data []byte) uint32 {
	type PartialPacket struct {
		Number *uint32 `json:"number,omitempty"`
	}

	var partial PartialPacket
	err := json.Unmarshal(data, &partial)
	if err == nil && partial.Number != nil {
		return *partial.Number
	}

	for i := 0; i < len(data)-10; i++ {
		if string(data[i:i+8]) == "\"number\":" {
			start := i + 8
			for start < len(data) && (data[start] == ' ' || data[start] == '\t' || data[start] == '\n') {
				start++
			}

			if start < len(data) && data[start] >= '0' && data[start] <= '9' {
				var number uint32
				for j := start; j < len(data) && data[j] >= '0' && data[j] <= '9'; j++ {
					number = number*10 + uint32(data[j]-'0')
				}
				return number
			}
		}
	}

	return 0
}

func sendAck(conn *net.UDPConn, clientAddr *net.UDPAddr, number uint32, success bool, checksum []byte) {
	ack := Ack{
		Number:  number,
		Success: success,
	}

	if checksum != nil {
		ack.Checksum = checksum
	}

	ackData, err := json.Marshal(ack)
	if err != nil {
		log.Printf("Ошибка кодирования ACK: %v", err)
		return
	}

	_, err = conn.WriteToUDP(ackData, clientAddr)
	if err != nil {
		log.Printf("Ошибка отправки ACK для пакета %d: %v", number, err)
		return
	}
}

func sendErrorAck(conn *net.UDPConn, clientAddr *net.UDPAddr, number uint32, errorMsg string) {
	log.Printf("Отправка ACK с ошибкой для пакета %d: %s", number, errorMsg)

	ack := Ack{
		Number:  number,
		Success: false,
	}

	ackData, err := json.Marshal(ack)
	if err != nil {
		log.Printf("Ошибка кодирования ACK с ошибкой: %v", err)
		return
	}

	_, err = conn.WriteToUDP(ackData, clientAddr)
	if err != nil {
		log.Printf("Ошибка отправки ACK с ошибкой: %v", err)
	}
}

func calculateChecksum(number uint32, timestamp time.Time, data []byte) []byte {
	hash := sha256.New()

	numBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(numBytes, number)
	hash.Write(numBytes)

	timestampBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(timestampBytes, uint64(timestamp.UnixNano()))
	hash.Write(timestampBytes)

	if data != nil {
		hash.Write(data)
	}

	return hash.Sum(nil)
}

func compareChecksums(a, b []byte) bool {
	if a == nil || b == nil {
		return false
	}
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
