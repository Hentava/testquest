package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net"
	"sync"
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
	Checksum []byte `json:"checksum"`
}

const (
	serverAddr   = "localhost:8080"
	totalPackets = 10000
	numWorkers   = 10
	ackTimeout   = 1 * time.Second
	bufferSize   = 10000
	maxRetries   = 3
)

func main() {
	// Разрешаем адрес сервера
	udpAddr, err := net.ResolveUDPAddr("udp", serverAddr)
	if err != nil {
		log.Fatal("Ошибка разрешения адреса:", err)
	}

	// Создаем UDP соединение с фиксацией адреса сервера
	conn, err := net.DialUDP("udp", nil, udpAddr)
	if err != nil {
		log.Fatal("Ошибка подключения:", err)
	}
	defer conn.Close()

	fmt.Printf("Клиент подключен к %s\n", serverAddr)
	fmt.Printf("Отправка %d пакетов используя %d воркеров...\n\n", totalPackets, numWorkers)

	// Каналы для коммуникации
	packetChan := make(chan *Packet, bufferSize)
	ackChan := make(chan *Ack, bufferSize)

	var wg sync.WaitGroup

	// Запуск получателя ACK
	wg.Add(1)
	go ackReceiver(conn, ackChan, &wg)

	// Запуск обработчика ACK
	wg.Add(1)
	go ackProcessor(ackChan, &wg, totalPackets)

	// Запуск рабочих для генерации пакетов
	var workersWg sync.WaitGroup
	for i := 0; i < numWorkers; i++ {
		workersWg.Add(1)
		go packetWorker(i, packetChan, &workersWg, totalPackets, numWorkers)
	}

	// Запуск монитора завершения рабочих
	workersWg.Wait()
	close(packetChan)
	fmt.Println("Все рабочие завершили генерацию пакетов")

	// Запуск отправителя пакетов
	wg.Add(1)
	go packetSender(conn, packetChan, &wg)

	// Ожидаем завершения всех горутин
	wg.Wait()

	fmt.Println("\nВсе пакеты обработаны")
}

func packetWorker(workerID int, packetChan chan<- *Packet, wg *sync.WaitGroup, totalPackets, numWorkers int) {
	defer wg.Done()

	packetsPerWorker := totalPackets / numWorkers
	start := workerID * packetsPerWorker
	end := start + packetsPerWorker

	if workerID == numWorkers-1 {
		end = totalPackets
	}

	for i := start; i < end; i++ {
		packet := generatePacket(uint32(i + 1))
		packetChan <- packet
	}

	fmt.Printf("Воркер %d сгенерировал пакеты %d-%d\n", workerID, start+1, end)
}

func generatePacket(number uint32) *Packet {
	// Генерация данных случайной длины
	iNum := int64(number)
	biNum := big.NewInt(iNum)

	dataLen, _ := rand.Int(rand.Reader, biNum)
	data := make([]byte, (dataLen.Int64() + iNum))
	rand.Read(data)

	timestamp := time.Now()

	packet := &Packet{
		Number:    number,
		Timestamp: timestamp,
		Data:      data,
		Checksum:  calculateChecksum(number, timestamp, data),
	}

	return packet
}

func packetSender(conn *net.UDPConn, packetChan <-chan *Packet, wg *sync.WaitGroup) {
	defer wg.Done()

	sentPackets := sync.Map{}
	var activeSenders sync.WaitGroup

	// Функция для отправки пакета с повторными попытками
	sendPacketWithRetry := func(packet *Packet) {
		defer activeSenders.Done()

		packetData, err := json.Marshal(packet)
		if err != nil {
			log.Printf("Ошибка кодирования пакета %d: %v", packet.Number, err)
			return
		}

		// Проверяем размер пакета
		if len(packetData) > 65527 {
			log.Printf("Пакет %d слишком большой: %d байт", packet.Number, len(packetData))
			return
		}

		for retry := 0; retry < maxRetries; retry++ {
			// Отправка пакета
			_, err = conn.Write(packetData)
			if err != nil {
				log.Printf("Ошибка отправки пакета %d (попытка %d): %v", packet.Number, retry+1, err)
				time.Sleep(time.Duration(retry+1) * time.Second)
				continue
			}

			// Ждем ACK с таймаутом
			ackReceived := false
			timeout := time.After(ackTimeout)

			for !ackReceived {
				select {
				case <-timeout:
					// Таймаут - пытаемся отправить снова
					if retry == maxRetries-1 {
						log.Printf("Пакет %d не доставлен после %d попыток", packet.Number, maxRetries)
						sentPackets.Delete(packet.Number)
						return
					}

				case <-time.After(100 * time.Millisecond):
					// Проверяем, не получен ли ACK (пакет удален из sentPackets)
					if _, exists := sentPackets.Load(packet.Number); !exists {
						ackReceived = true
					}
					continue
				}
			}
			if ackReceived {
				return // ACK получен
			}
			break
		}
	}

	// Обрабатываем пакеты из канала
	for packet := range packetChan {
		activeSenders.Add(1)
		time.Sleep(10 * time.Nanosecond) //балансировщик
		go sendPacketWithRetry(packet)
	}

	// Ждем завершения всех отправок
	activeSenders.Wait()
	fmt.Printf("Отправка завершена")
}

func ackReceiver(conn *net.UDPConn, ackChan chan<- *Ack, wg *sync.WaitGroup) {
	defer wg.Done()

	buffer := make([]byte, 65535)

	for {
		// Устанавливаем таймаут для чтения
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))

		// Используем Read() для чтения от "подключенного" адреса сервера
		n, err := conn.Read(buffer)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				// Таймаут - проверяем, не пора ли завершать
				select {
				case <-time.After(100 * time.Millisecond):
					continue
				default:
					// Даем время на обработку оставшихся пакетов
					time.Sleep(ackTimeout)
					return
				}
			}
			// Другие ошибки - выходим
			log.Printf("Ошибка чтения ACK: %v", err)
			return
		}

		var ack Ack
		err = json.Unmarshal(buffer[:n], &ack)
		if err != nil {
			// Игнорируем битые ACK
			continue
		}

		select {
		case ackChan <- &ack:
			// ACK успешно отправлен в канал
		default:
			// Канал полон, пропускаем ACK (редкий случай)
		}
	}
}

func ackProcessor(ackChan <-chan *Ack, wg *sync.WaitGroup, totalPackets int) {
	defer wg.Done()

	expectedNumber := uint32(1)
	ackBuffer := make(map[uint32]*Ack)
	packetsReceived := 0
	startTime := time.Now()

	for ack := range ackChan {
		if ack == nil {
			continue
		}

		ackBuffer[ack.Number] = ack
		packetsReceived++

		// Обрабатываем ACK в порядке номеров пакетов
		for {
			if bufferedAck, exists := ackBuffer[expectedNumber]; exists {
				if bufferedAck.Success {
					fmt.Printf("✓ Пакет %d доставлен\n", expectedNumber)
				} else {
					fmt.Printf("✗ Пакет %d поврежден\n", expectedNumber)
				}

				delete(ackBuffer, expectedNumber)
				expectedNumber++

				if expectedNumber > uint32(totalPackets) {
					break
				}
			} else {
				break
			}
		}

		if expectedNumber > uint32(totalPackets) {
			break
		}
	}

	// Финальная статистика
	lossRate := (float64(totalPackets) - float64(packetsReceived)) / float64(totalPackets) * 100
	elapsed := time.Since(startTime)

	fmt.Printf("\n=== ФИНАЛЬНАЯ СТАТИСТИКА ===\n")
	fmt.Printf("Всего отправлено пакетов: %d\n", totalPackets)
	fmt.Printf("Получено подтверждений: %d\n", packetsReceived)
	fmt.Printf("Процент потерь: %.2f%%\n", lossRate)
	fmt.Printf("Общее время: %v\n", elapsed)
	fmt.Printf("Средняя скорость: %.1f пакетов/сек\n", float64(totalPackets)/elapsed.Seconds())

	if lossRate > 3.0 {
		fmt.Printf("ВНИМАНИЕ: Процент потерь превышает 3%%!\n")
	} else {
		fmt.Printf("Процент потерь в пределах нормы (≤3%%)\n")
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
