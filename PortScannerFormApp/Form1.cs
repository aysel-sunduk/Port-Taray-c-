using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace PortScannerFormApp
{
    public partial class Form1 : Form
    {
        // Kontroller
        private TextBox txtIP;
        private TextBox txtPorts;
        private RadioButton rbTCP;
        private RadioButton rbUDP;
        private CheckBox cbPingFirst;
        private NumericUpDown numTimeout;
        private NumericUpDown numThreads;
        private Button btnStart;
        private Button btnStop;
        private Button btnExport;
        private Button btnScanLocal;
        private ListView lvResults;
        private StatusStrip statusStrip;
        private ToolStripStatusLabel lblStatus;
        private ProgressBar progressBar;

        private bool isScanning = false;
        private List<ScanResult> results = new List<ScanResult>();

        public Form1()
        {
            InitializeComponent();
            CreateControls();
            SetupEventHandlers();
        }

        private void CreateControls()
        {
            // Form özellikleri
            this.Text = "Port Tarayıcı";
            this.Size = new Size(850, 650);
            this.StartPosition = FormStartPosition.CenterScreen;

            // Hedef Bilgileri Grubu
            var gbTarget = new GroupBox()
            {
                Text = "Hedef Bilgileri",
                Location = new Point(20, 20),
                Size = new Size(350, 160)
            };

            // IP Adresi
            var lblIP = new Label() { Text = "IP Adresi:", Location = new Point(15, 25), AutoSize = true };
            txtIP = new TextBox() { Location = new Point(80, 22), Size = new Size(200, 20), Text = "127.0.0.1" };

            // Portlar
            var lblPorts = new Label() { Text = "Portlar:", Location = new Point(15, 55), AutoSize = true };
            txtPorts = new TextBox() { Location = new Point(80, 52), Size = new Size(200, 20), Text = "20-80,443,3389" };

            // Protokol Seçimi
            rbTCP = new RadioButton() { Text = "TCP", Location = new Point(80, 85), Checked = true };
            rbUDP = new RadioButton() { Text = "UDP", Location = new Point(190, 85),
                AutoSize = true // Metnin tamamını göster
               };

            // Ping CheckBox
            cbPingFirst = new CheckBox() { Text = "Önce Ping At", Location = new Point(80, 115), Checked = true };

            // Tarama Ayarları Grubu
            var gbSettings = new GroupBox()
            {
                Text = "Tarama Ayarları",
                Location = new Point(20, 180),
                Size = new Size(350, 100)
            };

            // Zaman Aşımı
            var lblTimeout = new Label() { Text = "Zaman Aşımı (ms):", Location = new Point(15, 25), AutoSize = true };
            numTimeout = new NumericUpDown()
            {
                Location = new Point(120, 22),
                Minimum = 100,
                Maximum = 10000,
                Value = 1000
            };

            // Thread Sayısı
            var lblThreads = new Label() { Text = "Max Paralel Tarama:", Location = new Point(15, 55), AutoSize = true };
            numThreads = new NumericUpDown()
            {
                Location = new Point(120, 52),
                Minimum = 1,
                Maximum = 100,
                Value = 10
            };

            // Butonlar
            btnStart = new Button() { Text = "Tarama Başlat", Location = new Point(400, 30), Size = new Size(120, 40) };
            btnStop = new Button() { Text = "Durdur", Location = new Point(540, 30), Size = new Size(120, 40), Enabled = false };
            btnExport = new Button() { Text = "Dışa Aktar", Location = new Point(400, 80), Size = new Size(120, 40) };
            btnScanLocal = new Button() { Text = "Yerel Portları Tara", Location = new Point(680, 30), Size = new Size(120, 40) };

            // Sonuç Listesi
            lvResults = new ListView()
            {
                Location = new Point(20, 300),
                Size = new Size(790, 200),
                View = View.Details,
                FullRowSelect = true,
                GridLines = true
            };

            // Sütunlar
            lvResults.Columns.Add("IP Adresi", 120);
            lvResults.Columns.Add("Port", 60);
            lvResults.Columns.Add("Protokol", 80);
            lvResults.Columns.Add("Durum", 100);
            lvResults.Columns.Add("Yanıt Süresi", 100);
            lvResults.Columns.Add("Servis", 120);

            // Durum Çubuğu
            statusStrip = new StatusStrip();
            lblStatus = new ToolStripStatusLabel() { Text = "Hazır" };
            statusStrip.Items.Add(lblStatus);

            // İlerleme Çubuğu
            progressBar = new ProgressBar()
            {
                Location = new Point(20, 510),
                Size = new Size(790, 20),
                Minimum = 0,
                Maximum = 100,
                Value = 0
            };

            // Kontrolleri forma ekle
            gbTarget.Controls.AddRange(new Control[] { lblIP, txtIP, lblPorts, txtPorts, rbTCP, rbUDP, cbPingFirst });
            gbSettings.Controls.AddRange(new Control[] { lblTimeout, numTimeout, lblThreads, numThreads });

            this.Controls.AddRange(new Control[] {
                gbTarget, gbSettings,
                btnStart, btnStop, btnExport, btnScanLocal,
                lvResults, progressBar, statusStrip
            });
        }
        private byte[] GetUdpProbeForPort(int port)
        {
            switch (port)
            {
                case 53: // DNS
                    return new byte[] { 0xAA, 0xAA, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
                case 123: // NTP
                    return Encoding.ASCII.GetBytes("\x1b" + new string('\0', 47));
                case 161: // SNMP
                    return Encoding.ASCII.GetBytes("\x30\x26\x02\x01\x01\x04\x06\x70\x75\x62\x6C\x69\x63\xA0\x19\x02\x01\x01\x02\x01\x00\x02\x01\x00\x30\x0E\x30\x0C\x06\x08\x2B\x06\x01\x02\x01\x01\x01\x00\x05\x00");
                default:
                    return Encoding.ASCII.GetBytes("PORT_SCAN");
            }
        }


        private void SetupEventHandlers()
        {
            btnStart.Click += BtnStart_Click;
            btnStop.Click += BtnStop_Click;
            btnExport.Click += BtnExport_Click;
            btnScanLocal.Click += BtnScanLocal_Click;
        }

        private async void BtnStart_Click(object sender, EventArgs e)
        {
            if (isScanning) return;

            isScanning = true;
            btnStart.Enabled = false;
            btnStop.Enabled = true;
            lvResults.Items.Clear();
            results.Clear();
            lblStatus.Text = "Tarama başlıyor...";

            try
            {
                var ips = ParseIPs(txtIP.Text);
                var ports = ParsePorts(txtPorts.Text);

                if (ips.Count == 0 || ports.Count == 0)
                {
                    MessageBox.Show("Geçerli bir IP aralığı ve port listesi girin");
                    return;
                }

                if (ips.Count * ports.Count > 1000)
                {
                    var result = MessageBox.Show($"{ips.Count * ports.Count} adet tarama yapılacak. Devam etmek istiyor musunuz?",
                                               "Çoklu Tarama Uyarısı",
                                               MessageBoxButtons.YesNo);
                    if (result != DialogResult.Yes) return;
                }

                progressBar.Minimum = 0;
                progressBar.Maximum = Math.Max(1, ips.Count * ports.Count);
                progressBar.Value = 0;

                bool isTcp = rbTCP.Checked;
                int timeout = (int)numTimeout.Value;
                bool pingFirst = cbPingFirst.Checked;

                await Task.Run(() =>
                {
                    int completedCount = 0;
                    Parallel.ForEach(ips, ip =>
                    {
                        if (!isScanning) return;

                        if (pingFirst && !PingHost(ip.ToString()))
                        {
                            UpdateStatus($"{ip} erişilemiyor - atlanıyor");
                            return;
                        }

                        foreach (var port in ports)
                        {
                            if (!isScanning) break;

                            UpdateStatus($"{ip}:{port} taranıyor...");
                            var result = CheckPort(ip, port, isTcp, timeout).Result;

                            this.Invoke((MethodInvoker)delegate
                            {
                                AddResultToList(result);
                                completedCount++;
                                int newValue = (int)((double)completedCount / (ips.Count * ports.Count) * progressBar.Maximum);
                                progressBar.Value = Math.Min(newValue, progressBar.Maximum);
                            });
                        }
                    });
                });
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Hata: {ex.Message}", "Tarama Hatası",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                isScanning = false;
                btnStart.Enabled = true;
                btnStop.Enabled = false;
                lblStatus.Text = $"Tarama tamamlandı. {results.Count} sonuç bulundu.";
                progressBar.Value = progressBar.Maximum;
            }
        }

        private async Task<ScanResult> CheckPort(IPAddress ip, int port, bool isTcp, int timeout)
        {
            var result = new ScanResult
            {
                IPAddress = ip.ToString(),
                Port = port,
                Protocol = isTcp ? "TCP" : "UDP",
                Status = "Kapalı",
                ResponseTime = "N/A",
                Service = "Bilinmiyor"
            };

            try
            {
                if (isTcp)
                {
                    using (var client = new TcpClient())
                    {
                        var task = client.ConnectAsync(ip, port);
                        if (await Task.WhenAny(task, Task.Delay(timeout)) == task)
                        {
                            result.Status = "Açık";
                            result.ResponseTime = "≤" + timeout + "ms";
                            result.Service = GetServiceName(port);
                        }
                    }
                }
                else
                {
                    using (var client = new UdpClient())
                    {
                        client.Client.ReceiveTimeout = timeout;
                        byte[] probe = GetUdpProbeForPort(port);
                        await client.SendAsync(probe, probe.Length, ip.ToString(), port);

                        try
                        {
                            var receiveTask = client.ReceiveAsync();
                            if (await Task.WhenAny(receiveTask, Task.Delay(timeout)) == receiveTask)
                            {
                                result.Status = "Açık (Yanıt Var)";
                                result.ResponseTime = "≤" + timeout + "ms";
                                result.Service = "UDP/" + GetServiceName(port);
                            }
                            else
                            {
                                result.Status = "Açık (Yanıt Yok)";
                            }
                        }
                        catch (SocketException ex)
                        {
                            // C# 7.3 uyumlu hata yönetimi
                            if (ex.SocketErrorCode == SocketError.ConnectionReset)
                            {
                                result.Status = "Kapalı (Firewall)";
                            }
                            else if (ex.SocketErrorCode == SocketError.TimedOut)
                            {
                                result.Status = "Açık (Timeout)";
                            }
                            else
                            {
                                result.Status = $"Hata: {ex.SocketErrorCode}";
                            }
                        }
                    }
                }
            }
            catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionRefused)
            {
                result.Status = "Reddedildi";
            }
            catch (Exception ex)
            {
                result.Status = $"Hata: {ex.Message}";
            }

            return result;
        }

        private void BtnStop_Click(object sender, EventArgs e)
        {
            isScanning = false;
            lblStatus.Text = "Tarama kullanıcı tarafından durduruldu.";
        }

        private void BtnExport_Click(object sender, EventArgs e)
        {
            if (results.Count == 0)
            {
                MessageBox.Show("Dışa aktarılacak sonuç yok.", "Bilgi", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            SaveFileDialog saveFileDialog = new SaveFileDialog
            {
                Filter = "CSV dosyası (*.csv)|*.csv|TXT dosyası (*.txt)|*.txt",
                Title = "Sonuçları Kaydet"
            };

            if (saveFileDialog.ShowDialog() == DialogResult.OK)
            {
                try
                {
                    using (System.IO.StreamWriter file = new System.IO.StreamWriter(saveFileDialog.FileName))
                    {
                        file.WriteLine("IP Adresi,Port,Protokol,Durum,Yanıt Süresi,Servis");
                        foreach (var result in results)
                        {
                            file.WriteLine($"{result.IPAddress},{result.Port},{result.Protocol}," +
                                          $"{result.Status},{result.ResponseTime},{result.Service}");
                        }
                    }
                    MessageBox.Show("Sonuçlar başarıyla kaydedildi.", "Başarılı", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
                catch (Exception ex)
                {
                    MessageBox.Show($"Kayıt hatası: {ex.Message}", "Hata", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }

        private void BtnScanLocal_Click(object sender, EventArgs e)
        {
            var localIp = GetLocalIPAddress();
            txtIP.Text = localIp;

            var commonPorts = new List<int> { 20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 3389 };
            txtPorts.Text = string.Join(",", commonPorts);

            BtnStart_Click(null, null);
        }

        private bool PingHost(string ip)
        {
            try
            {
                using (var ping = new Ping())
                {
                    var reply = ping.Send(ip, 1000);
                    return reply.Status == IPStatus.Success;
                }
            }
            catch
            {
                return false;
            }
        }

        private string GetServiceName(int port)
        {
            switch (port)
            {
                case 20: return "FTP-Data";
                case 21: return "FTP";
                case 22: return "SSH";
                case 23: return "Telnet";
                case 25: return "SMTP";
                case 53: return "DNS";
                case 67: return "DHCP Server";
                case 68: return "DHCP Client";
                case 69: return "TFTP";
                case 80: return "HTTP";
                case 110: return "POP3";
                case 123: return "NTP";
                case 137: return "NetBIOS";
                case 138: return "NetBIOS-DGM";
                case 139: return "NetBIOS-SSN";
                case 143: return "IMAP";
                case 161: return "SNMP";
                case 162: return "SNMP Trap";
                case 389: return "LDAP";
                case 443: return "HTTPS";
                case 445: return "SMB";
                case 465: return "SMTPS";
                case 587: return "SMTP (Submission)";
                case 636: return "LDAPS";
                case 993: return "IMAPS";
                case 995: return "POP3S";
                case 1433: return "MSSQL";
                case 1521: return "Oracle DB";
                case 3306: return "MySQL";
                case 3389: return "RDP";
                case 5432: return "PostgreSQL";
                case 5900: return "VNC";
                case 8080: return "HTTP-Alt";
                case 8443: return "HTTPS-Alt";
                default: return "Bilinmeyen";
            }
        }

        private List<IPAddress> ParseIPs(string input)
        {
            var ips = new List<IPAddress>();
            if (string.IsNullOrWhiteSpace(input)) return ips;

            try
            {
                if (input.Contains("/"))
                {
                    var parts = input.Split('/');
                    var baseIp = IPAddress.Parse(parts[0]);
                    var prefixLength = int.Parse(parts[1]);

                    uint ipBits = BitConverter.ToUInt32(baseIp.GetAddressBytes().Reverse().ToArray(), 0);
                    uint mask = uint.MaxValue << (32 - prefixLength);
                    uint firstIp = ipBits & mask;
                    uint lastIp = firstIp | ~mask;

                    for (uint i = firstIp; i <= lastIp; i++)
                    {
                        byte[] bytes = BitConverter.GetBytes(i);
                        ips.Add(new IPAddress(new[] { bytes[3], bytes[2], bytes[1], bytes[0] }));
                    }
                    return ips;
                }
                else if (input.Contains("-"))
                {
                    var parts = input.Split('.');
                    var rangeParts = parts[3].Split('-');

                    int start = int.Parse(rangeParts[0]);
                    int end = int.Parse(rangeParts[1]);

                    for (int i = start; i <= end; i++)
                    {
                        string ip = $"{parts[0]}.{parts[1]}.{parts[2]}.{i}";
                        ips.Add(IPAddress.Parse(ip));
                    }
                }
                else
                {
                    ips.Add(IPAddress.Parse(input));
                }
            }
            catch
            {
                ips.Add(IPAddress.Loopback);
            }
            return ips;
        }

        private List<int> ParsePorts(string input)
        {
            if (string.IsNullOrWhiteSpace(input))
                return new List<int>();

            try
            {
                if (input.Contains(","))
                {
                    return input.Split(',')
                              .Select(p => int.Parse(p.Trim()))
                              .ToList();
                }
                else if (input.Contains("-"))
                {
                    var parts = input.Split('-');
                    int start = int.Parse(parts[0]);
                    int end = int.Parse(parts[1]);

                    return Enumerable.Range(start, end - start + 1).ToList();
                }
                else
                {
                    return new List<int> { int.Parse(input) };
                }
            }
            catch
            {
                return new List<int> { 80 };
            }
        }

        private void AddResultToList(ScanResult result)
        {
            var item = new ListViewItem(result.IPAddress);
            item.SubItems.Add(result.Port.ToString());
            item.SubItems.Add(result.Protocol);
            item.SubItems.Add(result.Status);
            item.SubItems.Add(result.ResponseTime);
            item.SubItems.Add(result.Service);

            if (result.Status.Contains("Açık") || result.Status.Contains("Yanıt Var"))
                item.BackColor = Color.LightGreen;
            else if (result.Status.Contains("Filtre"))
                item.BackColor = Color.LightYellow;

            lvResults.Items.Add(item);
            lvResults.EnsureVisible(lvResults.Items.Count - 1);
            results.Add(result);
        }

        private void UpdateStatus(string message)
        {
            this.Invoke((MethodInvoker)delegate
            {
                lblStatus.Text = message;
            });
        }

        private string GetLocalIPAddress()
        {
            var host = Dns.GetHostEntry(Dns.GetHostName());
            foreach (var ip in host.AddressList)
            {
                if (ip.AddressFamily == AddressFamily.InterNetwork)
                {
                    return ip.ToString();
                }
            }
            return "127.0.0.1";
        }

        public class ScanResult
        {
            public string IPAddress { get; set; }
            public int Port { get; set; }
            public string Protocol { get; set; }
            public string Status { get; set; }
            public string ResponseTime { get; set; }
            public string Service { get; set; }
        }

        private void InitializeComponent()
        {
            this.SuspendLayout();
            this.ClientSize = new System.Drawing.Size(282, 253);
            this.Name = "Form1";
            this.ResumeLayout(false);
        }
    }
}