// Gets the Indywall install image from the update server: images/latest
// names the newest image with its size and SHA-256, and is signed with the
// Indywall signing key (tools indywall/publish-image.sh). Nothing that file
// does not name, and no file that does not match it, is used.
//
// C# 5 and .NET Framework 4 only: Build-Setup.ps1 compiles this with the
// compiler that comes with Windows.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace Indywall.Setup
{
    /// <summary>a problem to show the user as it is</summary>
    public class SetupException : Exception
    {
        public SetupException(string message) : base(message) { }
        public SetupException(string message, Exception inner) : base(message, inner) { }
    }

    /// <summary>what images/latest says</summary>
    public class ImageInfo
    {
        public string Version;
        public string FileName;
        public long Size;
        public string Sha256;

        // the name becomes a path here, so it is matched exactly
        static readonly Regex VersionPattern = new Regex(@"\A[0-9]{1,5}(\.[0-9]{1,5}){2,3}\z");

        public static ImageInfo Parse(string text)
        {
            var values = new Dictionary<string, string>();
            foreach (string raw in text.Split('\n'))
            {
                string line = raw.Trim();
                int equals = line.IndexOf('=');
                if (line.StartsWith("#") || equals < 1) continue;
                values[line.Substring(0, equals)] = line.Substring(equals + 1);
            }
            var info = new ImageInfo();
            string size;
            if (!values.TryGetValue("version", out info.Version) || !VersionPattern.IsMatch(info.Version) ||
                !values.TryGetValue("file", out info.FileName) || info.FileName != "Indywall_" + info.Version + "-dvd-amd64.iso" ||
                !values.TryGetValue("size", out size) ||
                !long.TryParse(size, NumberStyles.None, CultureInfo.InvariantCulture, out info.Size) || info.Size < 1 ||
                !values.TryGetValue("sha256", out info.Sha256) || !Regex.IsMatch(info.Sha256, @"\A[0-9a-f]{64}\z"))
            {
                throw new SetupException("The update server's image description cannot be read. A newer version of this installer may be needed.");
            }
            return info;
        }
    }

    /// <summary>signatures as tools' scripts/pkg_sign.sh makes them: SIGNATURE, the RSA signature of the
    /// file's SHA-256 (in hex), CERT, the public key, END</summary>
    public static class Signature
    {
        public static bool Verify(byte[] data, byte[] signatureFile, string publicKeyPem)
        {
            byte[] start = Encoding.ASCII.GetBytes("SIGNATURE\n");
            byte[] cert = Encoding.ASCII.GetBytes("\nCERT\n");
            if (signatureFile.Length < start.Length) return false;
            for (int i = 0; i < start.Length; i++) if (signatureFile[i] != start[i]) return false;
            int end = LastIndexOf(signatureFile, cert);
            if (end < start.Length) return false;
            // the key inside the signature file proves nothing: only ours counts
            byte[] signature = new byte[end - start.Length];
            Array.Copy(signatureFile, start.Length, signature, 0, signature.Length);
            byte[] message = Encoding.ASCII.GetBytes(ImageSource.Sha256Hex(data));
            using (var rsa = new RSACryptoServiceProvider())
            {
                rsa.PersistKeyInCsp = false;
                rsa.ImportParameters(ReadPublicKey(publicKeyPem));
                try { return rsa.VerifyData(message, "SHA256", signature); }
                catch (CryptographicException) { return false; }
            }
        }

        static int LastIndexOf(byte[] data, byte[] what)
        {
            for (int i = data.Length - what.Length; i >= 0; i--)
            {
                int j = 0;
                while (j < what.Length && data[i + j] == what[j]) j++;
                if (j == what.Length) return i;
            }
            return -1;
        }

        /// <summary>an RSA key from "-----BEGIN PUBLIC KEY-----" (SubjectPublicKeyInfo), which .NET
        /// Framework cannot read itself</summary>
        static RSAParameters ReadPublicKey(string pem)
        {
            byte[] der = Convert.FromBase64String(Regex.Replace(pem, "-----[A-Z ]+-----|\\s", ""));
            int at = 0;
            Enter(der, ref at, 0x30);                // SubjectPublicKeyInfo
            int algorithm = Enter(der, ref at, 0x30);
            at += algorithm;
            Enter(der, ref at, 0x03);                // the key, a bit string
            at++;                                    // without unused bits
            Enter(der, ref at, 0x30);                // RSAPublicKey
            var key = new RSAParameters();
            key.Modulus = Integer(der, ref at);
            key.Exponent = Integer(der, ref at);
            return key;
        }

        /// <summary>moves past a tag and its length; returns the length</summary>
        static int Enter(byte[] der, ref int at, byte tag)
        {
            if (der[at++] != tag) throw new CryptographicException("not an RSA public key");
            int length = der[at++];
            if (length < 0x80) return length;
            int bytes = length & 0x7f;
            length = 0;
            while (bytes-- > 0) length = length << 8 | der[at++];
            return length;
        }

        static byte[] Integer(byte[] der, ref int at)
        {
            int length = Enter(der, ref at, 0x02);
            int skip = der[at] == 0 ? 1 : 0;         // the sign byte
            byte[] value = new byte[length - skip];
            Array.Copy(der, at + skip, value, 0, value.Length);
            at += length;
            return value;
        }
    }

    /// <summary>what is happening ("Downloading", "Checking") and how far it is, in bytes</summary>
    public delegate void ImageProgress(string what, long done, long total);

    public class ImageSource
    {
        public const string DefaultUrl = "https://mirror.indywall.com/images/";

        readonly string url;
        readonly string publicKey;

        /// <summary>tries without a byte received before a download is given up</summary>
        public int Tries = 5;
        /// <summary>pause between tries, in milliseconds</summary>
        public int RetryWait = 5000;
        /// <summary>how long the server may stay silent, in milliseconds</summary>
        public int Timeout = 30000;

        public ImageSource(string url, string publicKey)
        {
            this.url = url.EndsWith("/") ? url : url + "/";
            this.publicKey = publicKey;
            // older .NET Framework versions would offer TLS 1.0 only
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
        }

        /// <summary>the newest image, from the signed description</summary>
        public ImageInfo Latest()
        {
            // the file and its signature are two downloads: when a release is published in between
            // they do not match, and the next try does
            for (int tries = 1; ; tries++)
            {
                byte[] data = null, signature = null;
                Exception error = null;
                try
                {
                    data = Small("latest");
                    signature = Small("latest.sig");
                }
                catch (WebException e)
                {
                    var answer = e.Response as HttpWebResponse;
                    if (answer != null && answer.StatusCode == HttpStatusCode.NotFound)
                        throw new SetupException("The update server has no install image at the moment. Try again later.", e);
                    error = e;
                }
                catch (IOException e) { error = e; }

                if (error == null && Signature.Verify(data, signature, publicKey))
                    return ImageInfo.Parse(Encoding.UTF8.GetString(data));
                if (tries >= 3)
                {
                    if (error != null)
                        throw new SetupException("Cannot reach the update server (" + new Uri(url).Host + "): " + error.Message, error);
                    throw new SetupException("The update server's image description is not signed by Indywall. Nothing was installed.");
                }
                Thread.Sleep(RetryWait);
            }
        }

        /// <summary>the image in <paramref name="directory"/>, downloaded unless it is there already;
        /// a download that was cut short goes on where it stopped</summary>
        public string Download(ImageInfo image, string directory, ImageProgress progress, CancellationToken cancel)
        {
            Directory.CreateDirectory(directory);
            string path = Path.Combine(directory, image.FileName);
            if (File.Exists(path) && new FileInfo(path).Length == image.Size &&
                FileSha256(path, progress, cancel) == image.Sha256)
            {
                WriteChecksum(path, image);
                return path;
            }

            string part = path + ".part";
            long have = Length(part);
            if (have > image.Size) { File.Delete(part); have = 0; }
            string drive = Path.GetPathRoot(Path.GetFullPath(directory));
            long free = new DriveInfo(drive).AvailableFreeSpace;
            if (free < image.Size - have)
                throw new SetupException(string.Format(CultureInfo.InvariantCulture,
                    "The image needs {0:0.0} GB on {1}, and only {2:0.0} GB is free.",
                    (image.Size - have) / 1e9, drive, free / 1e9));

            int failed = 0;
            while (have < image.Size)
            {
                cancel.ThrowIfCancellationRequested();
                long before = have;
                Exception error = null;
                try { Fetch(image, part, have, progress, cancel); }
                catch (WebException e) { error = e; }
                catch (IOException e) { error = e; }
                have = Length(part);
                if (have >= image.Size) break;
                failed = have > before ? 0 : failed + 1;
                if (failed >= Tries)
                    throw new SetupException("The download stopped: " + (error == null ? "the server sent no more data." : error.Message) +
                        " Start again to continue where it stopped.", error);
                cancel.WaitHandle.WaitOne(RetryWait);
            }

            if (FileSha256(part, progress, cancel) != image.Sha256)
            {
                File.Delete(part);
                throw new SetupException("The downloaded image is damaged and was deleted. Start again to download it once more.");
            }
            if (File.Exists(path)) File.Delete(path);
            File.Move(part, path);
            WriteChecksum(path, image);
            return path;
        }

        static long Length(string path)
        {
            return File.Exists(path) ? new FileInfo(path).Length : 0;
        }

        /// <summary>Install-Indywall.ps1 checks the image against this file once more</summary>
        static void WriteChecksum(string path, ImageInfo image)
        {
            File.WriteAllText(path + ".sha256", image.Sha256 + " " + image.FileName + "\n");
        }

        void Fetch(ImageInfo image, string part, long from, ImageProgress progress, CancellationToken cancel)
        {
            HttpWebRequest request = Request(image.FileName);
            if (from > 0) request.AddRange(from);
            using (var response = (HttpWebResponse)request.GetResponse())
            {
                // a server that ignores the range sends the file from its start
                bool resumed = response.StatusCode == HttpStatusCode.PartialContent &&
                    (response.Headers["Content-Range"] ?? "").StartsWith("bytes " + from.ToString(CultureInfo.InvariantCulture) + "-");
                if (!resumed && response.StatusCode != HttpStatusCode.OK)
                    throw new WebException("the server answered " + (int)response.StatusCode + ".");
                try
                {
                    using (Stream body = response.GetResponseStream())
                    using (var file = new FileStream(part, resumed ? FileMode.Append : FileMode.Create, FileAccess.Write))
                    {
                        long done = resumed ? from : 0;
                        byte[] buffer = new byte[1 << 17];
                        int read;
                        while ((read = body.Read(buffer, 0, buffer.Length)) > 0)
                        {
                            cancel.ThrowIfCancellationRequested();
                            if (done + read > image.Size) throw new SetupException("The update server sent more data than the image has.");
                            file.Write(buffer, 0, read);
                            done += read;
                            if (progress != null) progress("Downloading", done, image.Size);
                        }
                    }
                }
                catch
                {
                    // closing the response reads what is left of it otherwise, up to 2.6 GB
                    request.Abort();
                    throw;
                }
            }
        }

        HttpWebRequest Request(string name)
        {
            var request = (HttpWebRequest)WebRequest.Create(url + name);
            request.UserAgent = "Indywall-Setup";
            request.AllowAutoRedirect = false;
            request.Timeout = Timeout;
            request.ReadWriteTimeout = Timeout;
            if (request.Proxy != null) request.Proxy.Credentials = CredentialCache.DefaultCredentials;
            return request;
        }

        byte[] Small(string name)
        {
            using (var response = (HttpWebResponse)Request(name).GetResponse())
            using (Stream body = response.GetResponseStream())
            using (var data = new MemoryStream())
            {
                if (response.StatusCode != HttpStatusCode.OK)
                    throw new WebException("the server answered " + (int)response.StatusCode + ".");
                byte[] buffer = new byte[4096];
                int read;
                while ((read = body.Read(buffer, 0, buffer.Length)) > 0)
                {
                    data.Write(buffer, 0, read);
                    if (data.Length > 65536) throw new SetupException("The update server's image description cannot be read.");
                }
                return data.ToArray();
            }
        }

        public static string Sha256Hex(byte[] data)
        {
            using (var sha = new SHA256CryptoServiceProvider()) return Hex(sha.ComputeHash(data));
        }

        static string FileSha256(string path, ImageProgress progress, CancellationToken cancel)
        {
            using (var sha = new SHA256CryptoServiceProvider())
            using (var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20))
            {
                byte[] buffer = new byte[1 << 20];
                long done = 0;
                int read;
                while ((read = file.Read(buffer, 0, buffer.Length)) > 0)
                {
                    cancel.ThrowIfCancellationRequested();
                    sha.TransformBlock(buffer, 0, read, null, 0);
                    done += read;
                    if (progress != null) progress("Checking", done, file.Length);
                }
                sha.TransformFinalBlock(buffer, 0, 0);
                return Hex(sha.Hash);
            }
        }

        static string Hex(byte[] hash)
        {
            return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
        }
    }
}
