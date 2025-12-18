package com.example.NFC

import android.app.Activity
import android.app.PendingIntent
import android.content.Intent
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.MifareClassic
import android.nfc.tech.NfcA
import android.os.Bundle
import android.widget.TextView

class MainActivity : Activity() {

    private var nfcAdapter: NfcAdapter? = null
    private lateinit var tvStatus: TextView
    private lateinit var tvDetails: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        tvStatus = findViewById(R.id.tv_status)
        tvDetails = findViewById(R.id.tv_details)

        nfcAdapter = NfcAdapter.getDefaultAdapter(this)
        if (nfcAdapter == null) {
            tvStatus.text = "NFC не поддерживается на устройстве"
            tvDetails.text = ""
            return
        }
        tvStatus.text = if (nfcAdapter!!.isEnabled) "Поднесите карту к телефону" else "Включите NFC в настройках"
    }

    override fun onResume() {
        super.onResume()
        val intent = Intent(this, javaClass).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
        val pendingIntent = PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        nfcAdapter?.enableForegroundDispatch(this, pendingIntent, null, null)
    }

    override fun onPause() {
        super.onPause()
        nfcAdapter?.disableForegroundDispatch(this)
    }

    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        if (intent?.action == NfcAdapter.ACTION_TAG_DISCOVERED ||
            intent?.action == NfcAdapter.ACTION_TECH_DISCOVERED ||
            intent?.action == NfcAdapter.ACTION_NDEF_DISCOVERED) {

            val tag: Tag? = intent.getParcelableExtra(NfcAdapter.EXTRA_TAG)
            if (tag != null) {
                // UID
                val uidBytes = tag.id
                val uid = uidBytes.joinToString(":") { "%02X".format(it.toInt() and 0xFF) }

                val techList = tag.techList.joinToString(", ")


                val nfcA = NfcA.get(tag)
                val atqa = nfcA.atqa.joinToString(":") { "%02X".format(it.toInt() and 0xFF) }
                val sak = "%02X".format(nfcA.sak.toInt() and 0xFF)

                // Для MIFARE Classic: информация о памяти
                var memoryInfo = ""
                val mfc = MifareClassic.get(tag)
                if (mfc != null) {
                    memoryInfo = "${mfc.size / 1024} КБайт: ${mfc.sectorCount} секторов по ${mfc.blockCount / mfc.sectorCount} блока на сектор"
                }

                tvStatus.text = "Тип тега: ISO 14443-3A\nNXP - Mifare Classic 1k"
                tvDetails.text = "Имеющиеся технологии: $techList\nСерийный номер: $uid\nATQA: 0x$atqa\nSAK: 0x$sak\nИнформация о памяти: $memoryInfo"


                try {
                    mfc.connect()
                    val auth = mfc.authenticateSectorWithKeyA(0, MifareClassic.KEY_DEFAULT)  // Ключ по умолчанию: FF FF FF FF FF FF
                    if (auth) {
                        val block = mfc.readBlock(0)
                        val dataHex = block.joinToString(":") { "%02X".format(it.toInt() and 0xFF) }
                        tvDetails.append("\n\nДанные блока 0: $dataHex")
                    } else {
                        tvDetails.append("\n\nАутентификация не удалась (карта защищена)")
                    }
                    mfc.close()
                } catch (e: Exception) {
                    tvDetails.append("\n\nОшибка чтения данных: ${e.message}")
                }
            }
        }
    }
}


