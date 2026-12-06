class Sentinelav < Formula
  desc "Antivirus open-source multi-couches (Python, zéro dépendance)"
  homepage "https://github.com/Arian041/SentinelAV"
  url "https://github.com/Arian041/SentinelAV/archive/refs/tags/v1.0.2.zip"
  sha256 "REMPLACER_PAR_LE_SHA256_DU_ZIP"
  license "MIT"

  depends_on "python@3.11"

  def install
    libexec.install Dir["*"]
    bin.install Dir["sentinelav.py"]
    (bin / "sentinelav").write_env_script "#{libexec}/sentinelav.py", "#{Formula["python@3.11"].opt_bin}/python3"
  end

  test do
    system "#{bin}/sentinelav", "--list-quarantine", "--no-color"
  end
end
