-- VeriKalkanı test verisi (MySQL)
-- DİKKAT: Tüm veriler SAHTEDİR, sadece format olarak gerçekçidir. Gerçek kişi verisi DEĞİLDİR.

CREATE TABLE customers (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    full_name   VARCHAR(255) NOT NULL,
    tc_kimlik   CHAR(11)     NOT NULL,   -- 11 hane (maskelenecek)
    credit_card VARCHAR(19)  NOT NULL,   -- Luhn (maskelenecek)
    phone       VARCHAR(15)  NOT NULL,   -- telefon (maskelenecek)
    email       VARCHAR(255) NOT NULL,   -- e-posta (maskelenecek)
    iban        VARCHAR(34)  NOT NULL,   -- TR IBAN (maskelenecek)
    city        VARCHAR(255) NOT NULL    -- hassas DEĞİL (maskelenmemeli)
);

INSERT INTO customers (full_name, tc_kimlik, credit_card, phone, email, iban, city) VALUES
('Ahmet Yılmaz',  '10000000146', '4111111111111111', '5551234567', 'ahmet@example.com',  'TR330006100519786457841326', 'İstanbul'),
('Ayşe Demir',    '19191919190', '5500005555555559', '5329876543', 'ayse@example.com',   'TR120006200000100000000001', 'Ankara'),
('Mehmet Kaya',   '29292929292', '4000000000000002', '5061112233', 'mehmet@example.com', 'TR760006400000100000000002', 'İzmir'),
('Zeynep Şahin',  '38383838383', '5105105105105100', '5445556677', 'zeynep@example.com', 'TR980006700000100000000003', 'Bursa');
