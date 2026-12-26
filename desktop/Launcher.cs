using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

[assembly: AssemblyTitle("API Key Vault")]
[assembly: AssemblyDescription("本地加密的 AI 中转站与 API Key 管理工具")]
[assembly: AssemblyProduct("API Key Vault")]
[assembly: AssemblyVersion("0.1.10.0")]
[assembly: AssemblyFileVersion("0.1.10.0")]

namespace ApiKeyVault
{
    internal static class NativeMethods
    {
        public const int SW_RESTORE = 9;
        public const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
        public const int DWMWA_WINDOW_CORNER_PREFERENCE = 33;
        public const int DWMWA_BORDER_COLOR = 34;
        public const int DWMWA_CAPTION_COLOR = 35;
        public const int DWMWA_TEXT_COLOR = 36;
        public const int DWMWCP_ROUND = 2;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool SetDllDirectory(string lpPathName);

        [DllImport("user32.dll")]
        public static extern bool SetProcessDPIAware();

        [DllImport("user32.dll")]
        public static extern bool SetForegroundWindow(IntPtr hWnd);

        [DllImport("user32.dll")]
        public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

        [DllImport("dwmapi.dll")]
        public static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);
    }

    internal sealed class VaultMainForm : Form
    {
        private readonly string _url;
        private readonly string _profileDir;
        private readonly WebView2 _webView;
        private readonly bool _isChildWindow;
        private readonly List<VaultMainForm> _childWindows = new List<VaultMainForm>();
        private CoreWebView2Environment _sharedEnv;
        private string _theme = "obsidian";

        public VaultMainForm(string url, string profileDir, Icon appIcon, bool isChildWindow = false, CoreWebView2Environment sharedEnv = null, string initialTheme = "obsidian")
        {
            _url = url;
            _profileDir = profileDir;
            _isChildWindow = isChildWindow;
            _sharedEnv = sharedEnv;
            _theme = string.IsNullOrEmpty(initialTheme) ? "obsidian" : initialTheme;

            this.Text = isChildWindow ? "Probe Studio · API Key Vault" : "API Key Vault";
            this.Icon = appIcon;
            Rectangle workArea = Screen.PrimaryScreen != null ? Screen.PrimaryScreen.WorkingArea : new Rectangle(0, 0, 1920, 1080);
            int targetW = isChildWindow ? 1680 : 1920;
            int targetH = isChildWindow ? 960 : 1080;
            this.Size = new Size(Math.Min(targetW, workArea.Width), Math.Min(targetH, workArea.Height));
            this.MinimumSize = new Size(880, 580);
            this.StartPosition = FormStartPosition.CenterScreen;
            this.BackColor = Color.FromArgb(20, 14, 12);

            _webView = new WebView2();
            _webView.Dock = DockStyle.Fill;
            _webView.DefaultBackgroundColor = Color.FromArgb(20, 14, 12);
            this.Controls.Add(_webView);

            this.Load += OnFormLoad;
        }

        private bool IsSameLocalOrigin(string candidateUri)
        {
            Uri mainUri;
            Uri targetUri;
            if (!Uri.TryCreate(_url, UriKind.Absolute, out mainUri)) return false;
            if (!Uri.TryCreate(candidateUri, UriKind.Absolute, out targetUri)) return false;
            return targetUri.IsLoopback && targetUri.Port == mainUri.Port;
        }

        public async Task<CoreWebView2> InitializeChildWebViewAsync(CoreWebView2Environment env)
        {
            _sharedEnv = env;
            await _webView.EnsureCoreWebView2Async(env);
            ConfigureCoreWebView(_webView.CoreWebView2);
            return _webView.CoreWebView2;
        }

        private void ConfigureCoreWebView(CoreWebView2 core)
        {
            core.Settings.IsGeneralAutofillEnabled = false;
            core.Settings.IsPasswordAutosaveEnabled = false;
            core.Settings.IsStatusBarEnabled = false;
            core.Settings.AreDefaultContextMenusEnabled = true;
            core.Settings.AreBrowserAcceleratorKeysEnabled = true;

            core.DocumentTitleChanged += delegate
            {
                if (_isChildWindow && !string.IsNullOrEmpty(core.DocumentTitle))
                {
                    this.Text = core.DocumentTitle;
                }
            };

            core.NewWindowRequested += async delegate(object s, CoreWebView2NewWindowRequestedEventArgs args)
            {
                string uri = args.Uri;
                if (!string.IsNullOrEmpty(uri) && IsSameLocalOrigin(uri) && _sharedEnv != null)
                {
                    CoreWebView2Deferral deferral = args.GetDeferral();
                    try
                    {
                        VaultMainForm child = new VaultMainForm(uri, _profileDir, this.Icon, true, _sharedEnv, _theme);
                        _childWindows.Add(child);
                        child.FormClosed += delegate { _childWindows.Remove(child); };
                        child.Show();
                        CoreWebView2 childCore = await child.InitializeChildWebViewAsync(_sharedEnv);
                        args.NewWindow = childCore;
                        args.Handled = true;
                    }
                    catch
                    {
                        args.Handled = true;
                        try { Process.Start(uri); } catch { }
                    }
                    finally
                    {
                        deferral.Complete();
                    }
                    return;
                }

                args.Handled = true;
                if (!string.IsNullOrEmpty(uri) &&
                    (uri.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                     uri.StartsWith("https://", StringComparison.OrdinalIgnoreCase)))
                {
                    try
                    {
                        Process.Start(uri);
                    }
                    catch
                    {
                    }
                }
            };
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            ApplyThemeChrome(_theme);
        }

        private async void OnFormLoad(object sender, EventArgs e)
        {
            if (_isChildWindow) return;
            try
            {
                Directory.CreateDirectory(_profileDir);
                _sharedEnv = await CoreWebView2Environment.CreateAsync(null, _profileDir);
                await _webView.EnsureCoreWebView2Async(_sharedEnv);

                CoreWebView2 core = _webView.CoreWebView2;
                ConfigureCoreWebView(core);
                core.Navigate(_url);
            }
            catch (Exception ex)
            {
                MessageBox.Show(
                    "无法初始化内嵌 WebView2 视图，将改用系统默认浏览器打开。\n\n详情：" + ex.Message,
                    "API Key Vault",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning);
                try
                {
                    Process.Start(_url);
                }
                catch
                {
                }
            }
        }

        private static int MakeColorRef(int r, int g, int b)
        {
            return (b << 16) | (g << 8) | r;
        }

        public void ApplyThemeChrome(string theme)
        {
            if (string.IsNullOrEmpty(theme)) return;
            _theme = theme;
            foreach (VaultMainForm child in _childWindows.ToArray())
            {
                if (child != null && !child.IsDisposed)
                {
                    child.ApplyThemeChrome(theme);
                }
            }

            int darkMode = 1;
            int captionColor = MakeColorRef(20, 14, 12);
            int textColor = MakeColorRef(245, 241, 234);
            int borderColor = MakeColorRef(68, 54, 46);
            Color bgColor = Color.FromArgb(20, 14, 12);

            if (string.Equals(theme, "porcelain", StringComparison.OrdinalIgnoreCase))
            {
                darkMode = 0;
                captionColor = MakeColorRef(245, 241, 234);
                textColor = MakeColorRef(20, 14, 12);
                borderColor = MakeColorRef(212, 202, 190);
                bgColor = Color.FromArgb(245, 241, 234);
            }
            else if (string.Equals(theme, "gpt", StringComparison.OrdinalIgnoreCase))
            {
                darkMode = 1;
                captionColor = MakeColorRef(20, 20, 20);
                textColor = MakeColorRef(240, 240, 240);
                borderColor = MakeColorRef(56, 56, 56);
                bgColor = Color.FromArgb(20, 20, 20);
            }
            else if (string.Equals(theme, "aurora", StringComparison.OrdinalIgnoreCase))
            {
                darkMode = 1;
                captionColor = MakeColorRef(7, 19, 24);
                textColor = MakeColorRef(238, 251, 250);
                borderColor = MakeColorRef(28, 82, 92);
                bgColor = Color.FromArgb(7, 19, 24);
            }

            try
            {
                this.BackColor = bgColor;
                if (_webView != null)
                {
                    _webView.DefaultBackgroundColor = bgColor;
                }
            }
            catch
            {
            }

            if (!this.IsHandleCreated) return;
            try
            {
                IntPtr hWnd = this.Handle;
                int corner = NativeMethods.DWMWCP_ROUND;
                NativeMethods.DwmSetWindowAttribute(hWnd, NativeMethods.DWMWA_USE_IMMERSIVE_DARK_MODE, ref darkMode, sizeof(int));
                NativeMethods.DwmSetWindowAttribute(hWnd, NativeMethods.DWMWA_WINDOW_CORNER_PREFERENCE, ref corner, sizeof(int));
                NativeMethods.DwmSetWindowAttribute(hWnd, NativeMethods.DWMWA_CAPTION_COLOR, ref captionColor, sizeof(int));
                NativeMethods.DwmSetWindowAttribute(hWnd, NativeMethods.DWMWA_TEXT_COLOR, ref textColor, sizeof(int));
                NativeMethods.DwmSetWindowAttribute(hWnd, NativeMethods.DWMWA_BORDER_COLOR, ref borderColor, sizeof(int));
            }
            catch
            {
            }
        }
    }

    internal static class Program
    {
        private const string MutexName = @"Local\ApiKeyVault_Desktop_Mutex";
        private const string ActivateEventName = @"Local\ApiKeyVault_Desktop_Activate";

        private static Process _nodeProcess;
        private static VaultMainForm _mainForm;
        private static NotifyIcon _trayIcon;
        private static MenuItem _keepInTrayMenuItem;
        private static string _serverUrl = string.Empty;
        private static string _rootDir = string.Empty;
        private static string _currentTheme = "obsidian";
        private static bool _keepInTray = false;
        private static bool _trayHintShown = false;
        private static bool _isShuttingDown = false;

        [STAThread]
        private static int Main(string[] args)
        {
            _rootDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            SetupAssemblyLoader(_rootDir);

            try
            {
                NativeMethods.SetProcessDPIAware();
            }
            catch
            {
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            if (HasArg(args, "--smoke-test"))
            {
                string outFile = GetArgValue(args, "--smoke-test-out=");
                return RunSmokeTest(outFile);
            }

            return RunDesktopApp();
        }

        private static void SetupAssemblyLoader(string rootDir)
        {
            string libDir = Path.Combine(rootDir, @"desktop\lib");
            if (Directory.Exists(libDir))
            {
                try
                {
                    NativeMethods.SetDllDirectory(libDir);
                }
                catch
                {
                }
            }

            AppDomain.CurrentDomain.AssemblyResolve += delegate(object sender, ResolveEventArgs e)
            {
                try
                {
                    string shortName = new AssemblyName(e.Name).Name;
                    string candidate = Path.Combine(libDir, shortName + ".dll");
                    if (File.Exists(candidate))
                    {
                        return Assembly.LoadFrom(candidate);
                    }
                }
                catch
                {
                }
                return null;
            };
        }

        private static int RunDesktopApp()
        {
            bool createdNew;
            Mutex instanceMutex = new Mutex(true, MutexName, out createdNew);
            if (!createdNew)
            {
                try
                {
                    using (EventWaitHandle activateEvent = EventWaitHandle.OpenExisting(ActivateEventName))
                    {
                        activateEvent.Set();
                    }
                }
                catch
                {
                }
                instanceMutex.Close();
                return 0;
            }

            EventWaitHandle hostActivateEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ActivateEventName);
            try
            {
                string startError;
                if (!StartNodeBackend(out startError))
                {
                    MessageBox.Show(startError, "API Key Vault 启动失败", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return 1;
                }

                Icon appIcon = LoadAppIcon();
                string profileDir = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    @"ApiKeyVault\webview2-profile");

                _mainForm = new VaultMainForm(_serverUrl, profileDir, appIcon);
                _mainForm.FormClosing += OnMainFormClosing;

                SetupTrayIcon(appIcon);
                StartActivationListener(hostActivateEvent);

                Application.Run(_mainForm);
                return 0;
            }
            catch (Exception ex)
            {
                MessageBox.Show("程序发生异常：" + ex.Message, "API Key Vault", MessageBoxButtons.OK, MessageBoxIcon.Error);
                ShutdownApplication();
                return 1;
            }
            finally
            {
                hostActivateEvent.Close();
                try
                {
                    instanceMutex.ReleaseMutex();
                }
                catch
                {
                }
                instanceMutex.Close();
            }
        }

        private static void OnMainFormClosing(object sender, FormClosingEventArgs e)
        {
            if (_isShuttingDown) return;

            if (_keepInTray && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                _mainForm.Hide();
                if (!_trayHintShown && _trayIcon != null)
                {
                    _trayHintShown = true;
                    _trayIcon.ShowBalloonTip(
                        2500,
                        "API Key Vault 仍在后台运行",
                        "双击右下角托盘图标可重新打开，或右键选择「锁定并退出」。",
                        ToolTipIcon.Info);
                }
                return;
            }

            ShutdownApplication();
        }

        private static bool HasArg(string[] args, string flag)
        {
            if (args == null) return false;
            for (int i = 0; i < args.Length; i++)
            {
                if (string.Equals(args[i], flag, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        private static string GetArgValue(string[] args, string prefix)
        {
            if (args == null) return null;
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] != null && args[i].StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    return args[i].Substring(prefix.Length);
                }
            }
            return null;
        }

        private static int RunSmokeTest(string outFile)
        {
            string startError;
            try
            {
                if (!StartNodeBackend(out startError))
                {
                    WriteSmokeResult(outFile, "SMOKE_TEST_FAIL " + startError);
                    return 1;
                }

                string statusUrl = _serverUrl.TrimEnd('/') + "/api/status";
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(statusUrl);
                req.Method = "GET";
                req.Timeout = 5000;
                req.ReadWriteTimeout = 5000;

                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    if ((int)resp.StatusCode != 200)
                    {
                        WriteSmokeResult(outFile, string.Format("SMOKE_TEST_FAIL HTTP_{0}", (int)resp.StatusCode));
                        return 2;
                    }
                    using (Stream stream = resp.GetResponseStream())
                    using (StreamReader reader = new StreamReader(stream, Encoding.UTF8))
                    {
                        string body = reader.ReadToEnd();
                        if (body.IndexOf("api-key-vault", StringComparison.OrdinalIgnoreCase) < 0)
                        {
                            WriteSmokeResult(outFile, "SMOKE_TEST_FAIL unexpected_body=" + body);
                            return 3;
                        }
                    }
                }

                WriteSmokeResult(outFile, "SMOKE_TEST_OK " + _serverUrl);
                return 0;
            }
            catch (Exception ex)
            {
                WriteSmokeResult(outFile, "SMOKE_TEST_FAIL " + ex.Message);
                return 4;
            }
            finally
            {
                StopBackendProcesses();
            }
        }

        private static void WriteSmokeResult(string outFile, string text)
        {
            if (string.IsNullOrEmpty(outFile)) return;
            try
            {
                File.WriteAllText(outFile, text + Environment.NewLine, Encoding.UTF8);
            }
            catch
            {
            }
        }

        private static string ResolveNodePath(string rootDir)
        {
            string[] candidates = new string[]
            {
                Path.Combine(rootDir, @"runtime\node.exe"),
                Path.Combine(rootDir, "node.exe"),
            };

            for (int i = 0; i < candidates.Length; i++)
            {
                if (File.Exists(candidates[i])) return candidates[i];
            }

            string pathEnv = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
            string[] pathParts = pathEnv.Split(Path.PathSeparator);
            for (int i = 0; i < pathParts.Length; i++)
            {
                string dir = pathParts[i].Trim();
                if (string.IsNullOrEmpty(dir)) continue;
                try
                {
                    string candidate = Path.Combine(dir, "node.exe");
                    if (File.Exists(candidate)) return candidate;
                }
                catch
                {
                }
            }

            string programFilesNode = @"C:\Program Files\nodejs\node.exe";
            if (File.Exists(programFilesNode)) return programFilesNode;

            string localAppNode = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                @"Programs\nodejs\node.exe");
            if (File.Exists(localAppNode)) return localAppNode;

            return null;
        }

        private static bool StartNodeBackend(out string errorMessage)
        {
            errorMessage = null;
            string serverScript = Path.Combine(_rootDir, @"src\server.mjs");
            if (!File.Exists(serverScript))
            {
                errorMessage = "未找到服务端入口文件：\n" + serverScript;
                return false;
            }

            string nodePath = ResolveNodePath(_rootDir);
            if (string.IsNullOrEmpty(nodePath))
            {
                errorMessage = "未找到 Node.js 运行时 (node.exe)。\n请确认已安装 Node.js 20+，或将 node.exe 放到程序目录下的 runtime\\node.exe。";
                return false;
            }

            ManualResetEvent readyEvent = new ManualResetEvent(false);
            StringBuilder errorBuffer = new StringBuilder();
            string readyUrl = null;
            bool readyDisposed = false;

            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = nodePath;
            psi.Arguments = "\"" + serverScript + "\"";
            psi.WorkingDirectory = _rootDir;
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardInput = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            psi.StandardOutputEncoding = Encoding.UTF8;
            psi.StandardErrorEncoding = Encoding.UTF8;
            psi.EnvironmentVariables["VAULT_AUTO_PORT"] = "1";
            psi.EnvironmentVariables["VAULT_WATCH_STDIN"] = "1";

            Process proc = new Process();
            proc.StartInfo = psi;
            proc.EnableRaisingEvents = true;

            proc.OutputDataReceived += delegate(object sender, DataReceivedEventArgs e)
            {
                if (e.Data == null) return;
                if (e.Data.StartsWith("VAULT_READY_URL=", StringComparison.Ordinal))
                {
                    readyUrl = e.Data.Substring("VAULT_READY_URL=".Length).Trim();
                    if (!readyDisposed)
                    {
                        try { readyEvent.Set(); } catch { }
                    }
                }
                else if (e.Data.StartsWith("VAULT_THEME=", StringComparison.Ordinal))
                {
                    string theme = e.Data.Substring("VAULT_THEME=".Length).Trim();
                    if (!string.IsNullOrEmpty(theme))
                    {
                        _currentTheme = theme;
                        if (_mainForm != null && _mainForm.IsHandleCreated)
                        {
                            try
                            {
                                _mainForm.BeginInvoke(new MethodInvoker(delegate
                                {
                                    _mainForm.ApplyThemeChrome(_currentTheme);
                                }));
                            }
                            catch
                            {
                            }
                        }
                    }
                }
            };

            proc.ErrorDataReceived += delegate(object sender, DataReceivedEventArgs e)
            {
                if (e.Data == null) return;
                lock (errorBuffer)
                {
                    if (errorBuffer.Length < 2000)
                    {
                        errorBuffer.AppendLine(e.Data);
                    }
                }
            };

            proc.Exited += delegate
            {
                if (!readyDisposed)
                {
                    try { readyEvent.Set(); } catch { }
                }
            };

            if (!proc.Start())
            {
                readyDisposed = true;
                readyEvent.Close();
                errorMessage = "无法启动本地 Node.js 加密服务。";
                return false;
            }

            _nodeProcess = proc;
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();

            bool signaled = readyEvent.WaitOne(10000);
            readyDisposed = true;
            readyEvent.Close();

            if (!signaled || string.IsNullOrEmpty(readyUrl))
            {
                string detail;
                lock (errorBuffer)
                {
                    detail = errorBuffer.ToString().Trim();
                }
                errorMessage = string.IsNullOrEmpty(detail)
                    ? "本地加密服务启动超时，请检查端口或 Node.js 环境。"
                    : "本地加密服务启动失败：\n" + detail;
                StopBackendProcesses();
                return false;
            }

            _serverUrl = readyUrl;
            return true;
        }

        private static Icon LoadAppIcon()
        {
            try
            {
                Assembly asm = Assembly.GetExecutingAssembly();
                using (Stream stream = asm.GetManifestResourceStream("ApiKeyVault.app.ico"))
                {
                    if (stream != null)
                    {
                        return new Icon(stream);
                    }
                }
            }
            catch
            {
            }

            try
            {
                return Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            }
            catch
            {
                return SystemIcons.Application;
            }
        }

        private static void SetupTrayIcon(Icon appIcon)
        {
            _trayIcon = new NotifyIcon();
            _trayIcon.Icon = appIcon;
            _trayIcon.Text = "API Key Vault · 密钥保险库";
            _trayIcon.Visible = true;

            ContextMenu menu = new ContextMenu();

            MenuItem openItem = new MenuItem("打开主窗口", delegate
            {
                ShowAndActivateMainWindow();
            });
            openItem.DefaultItem = true;

            MenuItem browserItem = new MenuItem("在默认浏览器中打开", delegate
            {
                OpenInDefaultBrowser();
            });

            MenuItem dataDirItem = new MenuItem("打开加密数据目录", delegate
            {
                OpenDataDirectory();
            });

            MenuItem shortcutItem = new MenuItem("创建桌面快捷方式", delegate
            {
                CreateDesktopShortcut();
            });

            _keepInTrayMenuItem = new MenuItem("关闭窗口时驻留托盘", delegate
            {
                _keepInTray = !_keepInTray;
                _keepInTrayMenuItem.Checked = _keepInTray;
            });
            _keepInTrayMenuItem.Checked = _keepInTray;

            MenuItem exitItem = new MenuItem("锁定并退出", delegate
            {
                ShutdownApplication();
            });

            menu.MenuItems.Add(openItem);
            menu.MenuItems.Add(browserItem);
            menu.MenuItems.Add(dataDirItem);
            menu.MenuItems.Add(shortcutItem);
            menu.MenuItems.Add("-");
            menu.MenuItems.Add(_keepInTrayMenuItem);
            menu.MenuItems.Add("-");
            menu.MenuItems.Add(exitItem);

            _trayIcon.ContextMenu = menu;
            _trayIcon.DoubleClick += delegate
            {
                ShowAndActivateMainWindow();
            };
        }

        private static void StartActivationListener(EventWaitHandle activateEvent)
        {
            Thread listenerThread = new Thread(delegate()
            {
                while (!_isShuttingDown)
                {
                    try
                    {
                        if (!activateEvent.WaitOne(500)) continue;
                        if (_isShuttingDown) break;
                        if (_mainForm != null && _mainForm.IsHandleCreated)
                        {
                            _mainForm.BeginInvoke(new MethodInvoker(delegate
                            {
                                ShowAndActivateMainWindow();
                            }));
                        }
                    }
                    catch
                    {
                        break;
                    }
                }
            });
            listenerThread.IsBackground = true;
            listenerThread.Start();
        }

        private static void ShowAndActivateMainWindow()
        {
            if (_mainForm == null || _mainForm.IsDisposed) return;
            if (!_mainForm.Visible)
            {
                _mainForm.Show();
            }
            if (_mainForm.WindowState == FormWindowState.Minimized)
            {
                NativeMethods.ShowWindow(_mainForm.Handle, NativeMethods.SW_RESTORE);
            }
            _mainForm.Activate();
            NativeMethods.SetForegroundWindow(_mainForm.Handle);
        }

        private static void OpenInDefaultBrowser()
        {
            if (string.IsNullOrEmpty(_serverUrl)) return;
            try
            {
                Process.Start(_serverUrl);
            }
            catch (Exception ex)
            {
                MessageBox.Show("无法打开默认浏览器：" + ex.Message, "API Key Vault", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private static void OpenDataDirectory()
        {
            try
            {
                string dataDir = Path.Combine(_rootDir, "data");
                Directory.CreateDirectory(dataDir);
                Process.Start("explorer.exe", "\"" + dataDir + "\"");
            }
            catch (Exception ex)
            {
                MessageBox.Show("无法打开数据目录：" + ex.Message, "API Key Vault", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private static void CreateDesktopShortcut()
        {
            try
            {
                string desktopDir = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                string shortcutPath = Path.Combine(desktopDir, "API Key Vault.lnk");
                Type shellType = Type.GetTypeFromProgID("WScript.Shell");
                if (shellType == null)
                {
                    MessageBox.Show("当前系统不支持 WScript.Shell 创建快捷方式。", "API Key Vault", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }

                object shell = Activator.CreateInstance(shellType);
                object shortcut = shellType.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { shortcutPath });
                Type shortcutType = shortcut.GetType();
                shortcutType.InvokeMember("TargetPath", BindingFlags.SetProperty, null, shortcut, new object[] { Application.ExecutablePath });
                shortcutType.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, shortcut, new object[] { _rootDir });
                shortcutType.InvokeMember("IconLocation", BindingFlags.SetProperty, null, shortcut, new object[] { Application.ExecutablePath + ",0" });
                shortcutType.InvokeMember("Description", BindingFlags.SetProperty, null, shortcut, new object[] { "API Key Vault 中转站密钥保险库" });
                shortcutType.InvokeMember("Save", BindingFlags.InvokeMethod, null, shortcut, null);

                if (_trayIcon != null)
                {
                    _trayIcon.ShowBalloonTip(2500, "桌面快捷方式已创建", "已保存到桌面：API Key Vault.lnk", ToolTipIcon.Info);
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show("创建桌面快捷方式失败：" + ex.Message, "API Key Vault", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private static void StopBackendProcesses()
        {
            if (!string.IsNullOrEmpty(_serverUrl))
            {
                try
                {
                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create(_serverUrl.TrimEnd('/') + "/api/lock");
                    req.Method = "POST";
                    req.Headers.Add("X-Vault-Client", "1");
                    req.Timeout = 800;
                    req.ReadWriteTimeout = 800;
                    req.ContentLength = 0;
                    using (WebResponse resp = req.GetResponse())
                    {
                    }
                }
                catch
                {
                }
            }

            if (_nodeProcess != null)
            {
                try
                {
                    if (!_nodeProcess.HasExited)
                    {
                        try
                        {
                            _nodeProcess.StandardInput.Close();
                        }
                        catch
                        {
                        }
                        if (!_nodeProcess.WaitForExit(300))
                        {
                            _nodeProcess.Kill();
                        }
                    }
                }
                catch
                {
                }
                finally
                {
                    try
                    {
                        _nodeProcess.Dispose();
                    }
                    catch
                    {
                    }
                    _nodeProcess = null;
                }
            }
        }

        private static void ShutdownApplication()
        {
            if (_isShuttingDown) return;
            _isShuttingDown = true;

            if (_trayIcon != null)
            {
                try
                {
                    _trayIcon.Visible = false;
                    _trayIcon.Dispose();
                }
                catch
                {
                }
                _trayIcon = null;
            }

            StopBackendProcesses();

            try
            {
                if (_mainForm != null && !_mainForm.IsDisposed)
                {
                    _mainForm.Close();
                }
            }
            catch
            {
            }

            try
            {
                Application.Exit();
            }
            catch
            {
            }
        }
    }
}
