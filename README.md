# 概要
- Cとrubyでsha1によるハッシュ化のアルゴリズムを再現しました。
- 実行時にはかかった時間と処理された場所が表示されます。

# 準備(ファイル生成)
```sh
seq 1 10000000 > big.txt
```

# C
```c
./sha1 -f big.txt
```

# ruby
```ruby
ruby sha1.rb -f big.txt
```

# 参考
- sha1によるハッシュ化で実際に衝突するpdfと説明
  - https://shattered.io/
