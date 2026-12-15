
## ZFS raidz: escrita (P47)
- `fs_zfs_txg.rs`: `Raidz` (asize `vdev_raidz_asize`, deflate ratio, P/Q/R com GF(2^8) poly 0x1d, uma escrita por coluna via `raidz_map`), `Tx::dsize` (contabilidade deflacionada), sem fusão de escritas pendentes em raidz. `fs_zfs.rs` deixou de recusar raidz de discos simples (um vdev de topo, sem membro ausente).
- Juízes: `zdb -bcc` (testes `zfs_write_raidz1/2/3`, round trip completo) e kernel Linux (`tools/judge_zfs.sh`: import, scrub, conteúdo, escrita do kernel, re-import, scrub). O script agora exige `scrub repaired 0B`: com o polinômio errado (0x1b) o scrub reparou 1,45M (raidz2) e 2,99M (raidz3); com o certo, 0B.
- Continua recusado: mais de um vdev de topo (P46), raidz com membro ausente.

## ZFS: vários vdevs de topo (P46)
- `Tx` guarda o estado do alocador de cada vdev de dados (`Space`, `busy`, cursor); `select(v)` troca o ativo. Faixas e chaves de `pending`/`data_buf` levam o vdev nos 8 bits altos (`tag`/`untag`). Alocação em rodízio (`alloc_any`), o próximo vdev quando um enche; asize e paridade por vdev.
- Space maps: um por metaslab de cada vdev; em modo log, um único log space map por txg com as entradas de todos os vdevs. Uberblock gravado em todos os labels de todos os vdevs (inclusive log). Vdev de log não recebe dados. `Space::load_all`; o ZAP do vdev é achado pelo id.
- Fixtures (VM): `fixtures/zfs/zfs-images-multivdev.tar.xz` (`tools/make_zfs_multivdev_linux.sh`): stripe de 3 discos, 2 espelhos, raidz1 + disco, disco + log.
- Juízes: `zdb -bcc` (testes `zfs_write_stripe_of_three_disks`, `zfs_write_two_mirrors`, `zfs_write_raidz_plus_disk`, `zfs_write_disk_with_log_device`: round trip, reescrever e apagar dados do kernel; `zfs_power_cut_stripe`) e kernel Linux (`tools/judge_zfs.sh`: scrub com 0B reparados, conteúdo, escrita do kernel, re-import). Controle negativo: frees mandados ao vdev errado → zdb reprova.
- Limites: pool com vdev removido (holes) segue só leitura; classes de alocação (special/dedup) não são distinguidas: o motor aloca dados também nesses vdevs.

## XFS: quota em volume V4, F2FS > 8 TiB, chave em arquivo no LUKS, juiz de kernel para fscrypt
- XFS V4 (P22 resto): inodes versão 1/2 (número pela posição no buffer), dquot sem CRC/uuid, uma só flag "checked" (0x20, OQUOTA_CHKD) para grupo e projeto, e um só campo `gquotino` que serve de inode do projeto (grupo e projeto não ficam ligados juntos na V4). Imagens do kernel (`tools/make_xfs_quota_v4_linux.sh`, `fixtures/xfs/xfs-images-quota-v4.tar.xz`: `ug` e `up`). Juiz `xfs_repair -n`; controles negativos: contagem errada reprova, quota desligada no motor reprova.
- F2FS (P17): o limite de 8 TiB vinha de uma cota própria; o endereço de bloco é 32 bits, então o limite real é 16 TiB (`block_count < 2^32`). Teste com volume de 9 TiB (imagem esparsa, 4,7 milhões de segmentos) escrito e julgado pelo `fsck.f2fs`.
- LUKS: segredo `keyfile:CAMINHO` no `unlock_part` usa os bytes do arquivo (como `--key-file` do cryptsetup, sem cortar nova linha). Teste com `luksAddKey --key-file` binário em LUKS1 e LUKS2.
- Juiz de kernel para escrita criptografada com casefold (ext4 e F2FS), `tools/judge_crypt.sh`: o motor escreve nas pastas do kernel; a VM monta, carrega a chave pelo ioctl do kernel, compara 4045 arquivos byte a byte, acha os nomes por outras grafias, escreve e apaga, `fsck` limpo; o motor lê de volta o que o kernel escreveu. Fecha os resíduos de P3 e P5.

## ext4: fast commit (P8)
- `fs_ext4_journal.rs::fast_commits`: a área vem depois da parte circular (blocos lógicos `last()+1 .. maxlen`). Cada commit é HEAD(features, tid) ... TAIL(tid, crc); o TAIL ocupa o resto do bloco. CRC32C acumulado sobre cabeçalho e valor de cada tag (do HEAD até o `tid` do TAIL; sem o campo crc), semente 0, zerado a cada TAIL. Só vale o commit cujo HEAD e TAIL trazem o tid esperado (a sequência que sobra depois do replay do jbd2) e o CRC bate; a primeira falha encerra a varredura. Só se há log pendente (`s_start != 0`), como o kernel.
- `fs_ext4_fc.rs`: INODE copia o inode cru menos `i_block` (extent root novo se o cabeçalho for inválido), libera os blocos antigos e os remarca no fim; ADD_RANGE/DEL_RANGE editam a lista de runs e reescrevem a árvore; CREAT/LINK/UNLINK usam as primitivas de diretório do motor (CREAT de pasta monta o bloco com `.` e `..`); no fim, `fc_settle` remarca os blocos de cada inode tocado, refaz i_blocks, ajusta a contagem de links das pastas (2 + subpastas) e os totais do superbloco.
- Somente leitura: o replay roda sobre o `Staged` (blocos do log mostrados + escritas em memória) e o resultado é mostrado por cima; correção em `Staged::write_at`, que agora parte do conteúdo recuperado do log ao completar um bloco. Com escrita: aplica ao volume, só depois zera o log (`set_log`) e a flag `needs_recovery`.
- Fixtures: `tools/make_ext4_fc_linux.sh` (host, root, loop): o kernel só faz fast commit em `fsync` de arquivo (fsync de pasta é commit completo), então um arquivo âncora recebe um byte a cada passo; a imagem é copiada ainda montada; outra cópia é montada para o kernel fazer o replay e gerar o `.manifest` (`tools/tree_manifest.py`).
- Achado: a raiz fica com contagem de links certa só porque o motor recalcula; o kernel (5.x/6.x do host) deixa `Directories count wrong for group` no grupo depois do próprio replay.

## btrfs RAID5/6: leitura com disco ausente; F2FS roll-forward em pastas casefold e criptografadas
- `fs_btrfs_volume.rs::read_rebuilt`: sem cópia legível num chunk RAID5/6, lê a linha inteira (faixas como `Option`) e `rebuild_row` refaz a faixa perdida: um dado por P (XOR), um dado por Q quando P também falta (RAID6), dois dados por P+Q (GF(2^8), 0x11d, g=2). Mais perdas do que a paridade cobre dão erro. Teste: cada disco ausente (RAID5/6) e cada par (RAID6) lê `/d/big`, `/f`, `/d/s5` iguais; controles negativos (sem o XOR dos conhecidos; sem o termo P no caso de duas perdas) reprovam.
- F2FS roll-forward: inodes criptografados e pastas casefold deixam de ser recusados. Como no kernel, `recover_dentry` não adiciona entrada quando o inode traz `FADVISE_ENC_NAME` (byte 2, bit 0x08; o kernel deixa para o próximo checkpoint); pai casefold sem criptografia usa o `add_entry` que já faz o hash casefold. Continua recusado: pai criptografado **e** casefold (precisa da chave).
- Imagens: `tools/make_dirty_f2fs_cf.sh` (VM): casefold com arquivos novos e sobrescritos, e pastas criptografadas (com e sem casefold) com sobrescrita, append e truncate fsyncados; shutdown sem checkpoint; manifesto do kernel (com a chave carregada para as criptografadas). Testes: `f2fs_recover_equals_kernel_roll_forward` (já iterava `f2fs-dirty-*`) e `f2fs_recover_encrypted_folders_equals_kernel`; `fsck.f2fs` limpo.

## btrfs: replay do log tree (P11)
- `fs_btrfs_log.rs` (`Txn::replay_log`): na abertura para escrita, se o superbloco tem `log_root`, o motor lê a árvore de raízes do log (um log tree por subvolume), fixa os blocos do log (nada os realoca antes do commit), reaplica nas árvores carregadas e faz o commit, que zera `log_root`/`log_root_level` no superbloco. Antes recusava a escrita.
- Ordem como no kernel: (1) todos os INODE_ITEM — gerado 0 significa "só existe" (só o tamanho de arquivo regular é copiado); inode com links 0 no log é ignorado; arquivo regular encolhido perde os extents além do novo tamanho; xattrs que o log não tem somem; (2) resto em ordem de chave: INODE_REF/EXTREF e DIR_INDEX viram nomes (DIR_ITEM + DIR_INDEX + ref; conflito de nome ou de índice remove o antigo), EXTENT_DATA corta/divide os extents que se sobrepõem e registra no extent tree os extents que ainda não existem (reserva o espaço no grupo de blocos), EXTENT_CSUM, XATTR_ITEM; (3) faixas DIR_LOG_INDEX: entradas da faixa que o log não tem são removidas; refs de um inode que o log não lista somem; (4) contadores: links = nomes, tamanho de pasta = soma de 2*nome, nbytes de arquivo = soma dos extents; inode sem nome é apagado (pasta com nomes recusa).
- Achados: o inode de pasta no log traz lixo em `nbytes` (o motor mantém o do volume, 0 em pasta nova); o `..` da raiz (ref de 256 para 256) não tem entrada; extent registrado pelo replay e depois sem dono (arquivo feito, logado e removido) é devolvido ao espaço livre, senão o `btrfs check` acusa "owner ref check failed".
- Fixtures: `tools/make_btrfs_log_linux.sh` (host, sem VM: o kernel monta btrfs em loop). Cria arquivos, nomes, subvolume, pasta de 300 entradas, rename, hardlink, symlink, xattr, truncate, sobrescrita parcial, hole punch, tudo com fsync e `commit=3600`, copia a imagem montada e guarda a árvore que o kernel mostra ao montar uma cópia (`.manifest`). Três imagens: padrão, `compress-force=zstd`, nó de 4 KiB.
- Testes (`tests/all/btrfs_log.rs`): o kernel monta a imagem escrita pelo motor e vê a mesma árvore (modo, links, tamanho, sha256) + xattrs conferidos no motor, `btrfs check --check-data-csum` limpo, log zerado; leitura não altera a imagem; corte de energia em 12 pontos do replay (reabre, árvore igual). Controle negativo: sem o replay a árvore difere.
- Limites: leitura somente-leitura mostra o estado do último commit (sem o log); log com tipos de item que não conheço (ex.: chunk/dev) é ignorado; reflink/clone dentro do log não testado.

## ZFS: escrita em datasets criptografados (P48)
- Só escreve em dataset **destravado** (a chave vem do `unlock`); dataset travado continua recusando (`Tx::new`). Chave versão 0 (formato antigo) só leitura. O `reload` depois de cada operação refaz o pool e agora **reaplica as chaves** (antes os datasets voltavam travados).
- Formato (lido do OpenZFS, `zio_crypt.c`/`zio.c`/`zio_checksum.c`), tudo validado primeiro **na leitura** de blocos feitos pelo kernel (o que antes não era checado agora é: MAC do bloco de dnodes com AAD, MAC dos indiretos, MAC dos tipos não criptografados, os dois MACs do objset). Por isso o leitor ficou mais estrito: um bloco com MAC errado é `Corrupt`.
  - `blkptr_auth_buf` = **prop (8 B LE) + MAC (16 B, palavras 2 e 3 do checksum; zero no tipo OBJSET) + pad (8 B zero, versão 1)**. A ordem prop→MAC foi o erro que custou a depuração. Prop portável: buraco → 0; nível ≠ 0 → zera byteorder, compress e põe psize 0; sempre zera dedup e checksum. Buraco = asize (palavra 0 do DVA, 24 bits) zero nos DVAs 0 e 1, e no 2 se o bloco não é de dado criptografado.
  - Bloco L0 de tipo criptografado: AES-GCM/CCM, AAD vazio; sal nas 8 B de `dva[2].word0`, IV 8 B em `dva[2].word1` + 4 B na metade alta do `fill`; MAC nas palavras 2–3 do checksum; chave do bloco = HKDF-SHA512(mestra, info = sal). O checksum é o do texto **cifrado**; checksum fraco (fletcher) faz `w0 ^= w2, w1 ^= w3` antes de pôr o MAC; sha256/512/skein/edonr/blake3 não dobram. `Bp::encode` agora preserva sal/IV.
  - Bloco de dnodes (tipo 10): só os bonus de dnodes vivos com bonustype criptografado são cifrados (uma mensagem, em ordem de slot, de `64+nblk*128` até o fim do slot, menos o spill); o resto do bloco entra no **AAD**: por dnode, 64 B do núcleo (flags & 4, `dn_used` = 0) + auth buf de cada bp (+ spill) + o bonus dos que não são cifrados (slots vazios também). Sem bonus cifrado o bloco fica em claro, mas sal/IV/MAC vão no bp.
  - Indireto (nível > 0): não é cifrado; MAC = SHA-512 de todos os auth bufs dos bps do bloco (buracos incluídos, sobre os dados **descomprimidos**), 16 B. Tipo não criptografado em L0: MAC = HMAC-SHA512(chave HMAC, bytes físicos)[..16].
  - Objset: bp com crypt=1, sem cifrar, checksum normal. `os_portable_mac` = HMAC-SHA512 sobre `os_type` **com bytes invertidos** (quirk do `le_bswap`), flags & 0 (a máscara portável está vazia), e núcleo+auth bufs do metadnode. `os_local_mac` = HMAC sobre os flags e os dnodes userused/groupused/projectused; zero se a contabilidade não está completa ou os dnodes não existem. 
  - Sal e IV nunca se repetem: sal = HMAC(chave HMAC, "rawfs-salt"‖semente‖txg), IV = HMAC(…"rawfs-iv"‖semente‖contador); a semente é o relógio em ns + hasher aleatório no início do `Tx` (uma txg refeita depois de queda não reaproveita IV).
- Código: `fs_zfs_crypt.rs` (`bp_auth`, `dnode_auth`, `indirect_mac`, `objset_macs`, `ZioKey::{encrypt, decrypt, check_objset, check_authenticated}`; a chave HMAC de 64 B agora é guardada), `fs_zfs_txg.rs::protect` (chamado em `put_block`) e MACs do objset em `sync_objset`, `fs_zfs_pool.rs` (checagem de MAC na leitura, `Bp::encode`).
- Testes: `crypt_zfs_write_every_suite_and_key_format` (GCM/CCM 128/192/256, senha/hex/raw, filho herdado, pasta sem criptografia no mesmo pool; cria, reescreve, renomeia, apaga, xattr, link, 2 rodadas; relê pelos MACs e `zdb -bcc` a cada etapa), `crypt_zfs_blocks_carry_fresh_salts_and_ivs_and_the_right_macs` (texto claro não aparece no disco), `crypt_zfs_power_cut_anywhere` (corte de energia em cada escrita; MACs e zdb), `crypt_zfs_locked_datasets_are_never_written`. Controle negativo: um bit trocado no MAC do indireto reprova a leitura.
- **Juiz de kernel** `tools/judge_crypt_zfs.sh`: o motor escreve em 8 datasets; a VM (OpenZFS 2.2.2) importa, `zfs load-key` (senha, hex, raw), monta (o kernel checa os MACs do objset), scrub sem erros, lê **todos** os arquivos (MAC de dado, dnode e indireto) e bate com o esperado em 6 árvores, escreve e apaga, exporta, reimporta, scrub de novo; o motor lê de volta o que o kernel escreveu e `zdb -bcc` aprova.
- Limites: ZIL de dataset criptografado pendente continua recusado (como nos outros); sem `zfs change-key`, criação de datasets, nem clone/snapshot novo de criptografado; pool big-endian só leitura.

## btrfs: simple quotas (squota) (P12, parte 1)

- Volume com incompat `simple_quota` (bit 16) e `qgroup_status` com SIMPLE_MODE (flag 1<<3): `Txn.squota = Some(enable_gen)` (campo em 32..40 do item de status). Antes só era marcado "inconsistente" (rescan do kernel); em squota não existe rescan, então a contagem é mantida de verdade.
- Regra (fonte: `fs/btrfs/qgroup.c`, `extent-tree.c`): extent de dados novo leva **owner ref** (tipo 172, `root_id`) como PRIMEIRA ref inline; o dono é o subvolume que escreveu. Tree block não leva owner ref: o dono é o `owner` do cabeçalho do bloco. Só conta extent com geração ≥ `enable_gen` e dono em subvolume (5 ou 256..).
- Cobrança: +tamanho na criação (`add_data_extent`, `queue_blocks`), −tamanho quando a última ref some (`edit_ref`, dono lido da owner ref ou do mapa `sq_owner` preenchido em `release`). Deltas por raiz em `sq_delta`; `sq_flush` (antes do passo 2 do commit) soma em `qgroup_info` (rfer e excl iguais, `*_cmpr` ficam 0 como no kernel), sobe pelos `qgroup_relation`, cria `qgroup_info`+`qgroup_limit` de subvolume novo e atualiza `generation`.
- Juízes: `btrfs check --qgroup-report` (progs ≥ 6.7; compara só rfer/excl) nos testes `btrfs_squota`, com controle negativo (sem `sq_flush` reprova); `tools/judge_btrfs_squota.sh` (kernel monta, lê, escreve, apaga, snapshot, delete de snapshot, sem aviso no dmesg, recontagem limpa antes e depois).
- Ferramentas: os testes de squota pulam com progs < 6.7. progs 6.17 foi compilado para teste (fora do zip) e o fixture antigo `btrfs.img` reprova nele ("space info key for a block group that doesn't exist"), por isso a suíte usa o `btrfs` de sempre e só os testes de squota exigem o novo (PATH).
- Achado: `null_blk` precisa de `memory_backed=1`, senão lê zeros (era essa a causa do mkfs zoned falhar).

## btrfs: volumes zonados, zonas emuladas (P12, parte 2)

- Incompat `zoned` (bit 12) aceito para escrita. `mkfs.btrfs -O zoned` num arquivo comum cria zonas **emuladas** de 256 MiB (superblocos nos lugares de sempre, 64 KiB / 64 MiB / 256 GiB); o kernel monta em modo zonado. É o que o motor escreve. Zonas sequenciais reais (SMR/ZNS) têm o superbloco em log nas duas primeiras zonas: **não** são abertas (sem como testar fora de dispositivo zonado, e o app não enxerga esses discos no Windows).
- Tamanho da zona: o menor chunk single/DUP/espelhado (todo stripe é uma zona), 256 MiB se não houver.
- Regras implementadas: (1) só se aloca no fim do block group: o que está abaixo do último byte usado continua livre no disco (a free space tree fica exata) mas entra em `pinned` (`Txn::append_only`), como o que a própria transação libera; (2) chunk novo = uma zona inteira por stripe, alinhado a zona, a primeira zona (superbloco) fica de fora; sem encolher o tamanho.
- Juízes: `btrfs check --check-data-csum` (testes `btrfs_zoned`: ordem de escrita, apagar e reescrever, subvolume, várias zonas) e `tools/judge_btrfs_zoned.sh` (kernel 6.18 monta em modo zonado, lê, escreve, apaga, sem aviso).
- Achado do ambiente: o kernel 6.18 cria, em zonas emuladas, chunks de 416 MiB (até em offset 1 MiB) que o btrfs-progs 6.17 recusa ("zoned: unaligned block group"), mesmo num volume que só o kernel tocou. Por isso o juiz pula a recontagem quando o kernel acrescentou chunk. Não é do motor.
- Ferramentas: `RAWFS_BTRFS_NEW=<pasta>` aponta para um btrfs-progs ≥ 6.7 (squota e zoned); sem isso os testes novos usam o do PATH e pulam se for velho.

## F2FS: volumes zonados (P16)

- Volume zonado = dois dispositivos: o primeiro regular (metadados, mais uma seção de dados), os outros zonados (host-managed, zona = seção). Gerador: `tools/make_f2fs_zoned_linux.sh` (VM, null_blk `memory_backed=1`, `mkfs.f2fs -m -c`); o disco regular precisa de 128 MiB (80 e 96 MiB o mkfs recusa). Fixture: `fixtures/f2fs/f2fs-images-zoned.tar.xz` (meta, dispositivo zonado até o ponteiro de escrita de cada zona, `.wp`, `.manifest` do que o kernel viu).
- Correção em `devs::device_lengths`: o primeiro dispositivo tem `cp_blkaddr` blocos antes dos segmentos principais (uma zona inteira num volume zonado, um segmento num normal); o "+1 segmento" fixo só valia para o normal.
- `fs_f2fs_zone.rs`: as escritas num dispositivo zonado ficam num buffer (leitura enxerga o buffer); o log reserva (zeros) cada bloco que toma; `flush` grava em ordem de bloco, uma corrida por escrita, sem atravessar o fim de zona. O checkpoint faz `flush` antes de gravar o pack, então os dados chegam antes do ponteiro. Falha numa operação (`rollback`) descarta o buffer.
- Alocação: seção = zona; LFS apenas (sem SSR em volume zonado); a seção liberada vira candidata de novo (o kernel zera a zona com discard; aqui o teste trata escrita no início de uma zona com dados como reset). Só zonas com uma seção cada; zonas com 1 segmento por zona recusam.
- Recusa: sem o dispositivo zonado (só leitura), metadados fora do primeiro dispositivo, segmentos por seção < 2.
- Juízes: (1) `tests/all/f2fs_zoned.rs`: o dispositivo zonado é um arquivo com ponteiro de escrita por zona; escrita fora do ponteiro, ou além do fim da zona, é erro; `fsck.f2fs` do host (nomes dos dispositivos reescritos nas cópias) limpo depois de escrever, encher zonas e rodar 90 rodadas de 40 MB (zonas reaproveitadas, `resets > 0`). Controle negativo: sem o buffer, o teste falha ("write pointer"). A reserva de bloco não é exercitada por esses testes (nenhum bloco tomado fica sem ser escrito). (2) `tools/judge_f2fs_zoned.sh` (VM): devolve as imagens do motor a uma null_blk zonada real, zona a zona até o ponteiro; `fsck.f2fs`, mount, leitura de todos os arquivos conferida por sha256, escrita de 110 MB e apagamentos pelo kernel, umount, `fsck.f2fs` limpo, remount; `FAILS=0`.
- Fora: `packed_ssa` e `device_alias` (o `mkfs.f2fs` 1.16 responde "Wrong features": sem gerador e sem juiz; o motor segue recusando escrita), `ro` (limite do formato). Em dispositivo zonado real o motor não tem como saber o ponteiro de escrita: só imagens em arquivo.

## ZFS: replay do log de intenção (ZIL, P49)
- Antes: dataset com ZIL pendente → `Dirty` (só importando com ZFS). Agora a primeira escrita reproduz o log (`src/fs_zfs_replay.rs`, filho de `fs_zfs_write`) num único txg e zera o cabeçalho do ZIL (`Tx.clear_zil`, `osb[512..704]`).
- Cadeia lida e verificada (zilog2/fletcher4 com o verificador do bp; termina na primeira falha). Só vale `txg > ub.txg` e `seq > replay_seq`; log reclamado respeita `claim_blk_seq/claim_lr_seq`.
- Registros: CREATE/MKDIR/SYMLINK, REMOVE/RMDIR, LINK, RENAME, WRITE (inline e indireto), TRUNCATE, SETATTR (máscara ATTR_* do Linux). Objetos criados com o foid e a geração do registro (`create_at`, `new_zap_at`). Outros tipos (ACL/xattr/clone_range/exchange/whiteout/WRITE2) param o replay com mensagem, sem alterar nada. WRITE/TRUNCATE/SETATTR de objeto inexistente são ignorados (out-of-order OK).
- Blocos da cadeia nascidos até o último txg gravado estão no space map: são liberados sem contabilidade de dataset (`Tx::free_unaccounted`); os mais novos não estão no mapa e só ficam protegidos (`Tx::keep_range`). Sem isso o zdb acusa vazamento (visto em 0x42000).
- `zil_pending` agora é calculado lendo a cadeia (havia falso negativo: bloco com birth == ub.txg).
- Pool não exportado (estado ativo) continua recusado; `ZfsFs::open_members_force` equivale a `import -f` (chamador garante que ninguém usa o pool).
- Testes: `zfs_zil` (3), `zfs_power_cut_during_log_replay` (corte em cada escrita, zdb + árvore = manifesto do kernel). Controle negativo: ignorar TX_WRITE falha a comparação (`size of /also-gone.bin`). Juiz VM: `tools/judge_zfs_zil.sh` (import, scrub, árvore = replay do kernel; zdb sem vazamentos).
- Limites: ZIL de dataset criptografado e pools FreeBSD/illumos (máscara de setattr diferente) continuam recusados/documentados; log de clone ok.

## ZFS: allocation classes (special e dedup), P49 parte 2
- Feature `org.zfsonlinux:allocation_classes` entrou em WRITE_FEATURES. A classe do vdev vem da ZAP do vdev no MOS (`org.zfsonlinux:allocation_bias`, "special"/"dedup"), não do nvlist do label (que não traz `alloc_bias`).
- O escritor mantém o space map e o log space map de todos os vdevs (liberar bloco que o kernel pôs no special funciona), mas aloca só nos vdevs normais (`Space.class_bias`, filtro em `alloc_any`). Metadados novos ficam, portanto, no vdev normal (permitido; o kernel só prefere o special).
- Primeiro erro visto: `no unflushed-txg object` no vdev dedup, porque o motor alocava nele (o objeto só existe depois de atividade no vdev).
- Testes: `zfs_write_with_special_and_dedup_vdevs` (round trip + reescrita/apagar de dados do kernel, `zdb -bcc` a cada passo) e a entrada `class` do juiz de kernel `tools/judge_zfs.sh` (import, scrub 0B reparados, conteúdo, escrita do kernel, reimport; FAILS=0). Fixture `fixtures/zfs/zfs-images-class.tar.xz`.
- Outras features ativas continuam recusadas, por classe: `device_removal`/`obsolete_counts`/`indirect_refcount` (vdev removido: só leitura), `block_cloning` e `fast_dedup` (tabelas BRT/DDT teriam de acompanhar cada free), `raidz_expansion`, `draid`, `device_rebuild`, `redacted_datasets`: nenhuma é criável por escrita do motor e exigem manter estruturas que o `zdb` só confere parcialmente.

## UFS: gjournal, NFSv4 ACL, limites (grupo 2)
- **gjournal** (`FS_GJOURNAL`): escreve quando o setor de metadados do provider (últimos 512 B, magic `GEOM::JOURNAL`, campos little-endian: versão @16, tipo @24 (3 = dados+journal), jstart @25, jend @33, flags @53 (bit 0 = CLEAN), tamanho do provider @77) diz que o journal está vazio; confere que o provider termina onde a fonte termina e que o FS acaba antes de jstart. O setor de metadados e o journal nunca são tocados. Journal com registros → `Dirty`; sem metadados/provider em outra posição → recusa. MD5 do metadado não é conferido (sem dependência). Limite: volume numa partição que não é a última do disco não pode ser conferido (recusa). Fixtures `gjc`/`gjl` (VM FreeBSD, `tools/make_ufs_gjournal_freebsd.sh`). Juiz: `tools/judge_ufs_gjournal.sh` (FreeBSD anexa o gjournal à imagem escrita pelo motor, `fsck_ffs -n` limpo antes e depois de uma escrita do kernel, sha256 do arquivo novo conferido). Testes: 3 em `ufs_gjournal` (inclui quatro controles negativos no setor de metadados).
- **NFSv4 ACL** (`FS_NFS4ACLS`, 0x100, só UFS2 little-endian com `FS_METACKHASH`: 0x100 é WAPBL no NetBSD): objetos sem ACL (o modo basta, sem EA) são escritos normalmente; objeto com `system:nfs4.acl` mantém a ACL (reescrever conteúdo, renomear e ligar são permitidos), mas `chmod` é recusado (o kernel reescreve a ACL), nada é criado sob pasta cuja ACL tem entradas herdáveis (FILE/DIRECTORY_INHERIT) e a ACL em si não é editada. Fixture `nfs4.img.gz`; juiz `tools/judge_ufs_nfs4.sh` (getfacl igual ao de origem, arquivo criado pelo kernel herda a ACL, `fsck_ffs -n` limpo).
- Sem ação, por política já em vigor e testada: volume sujo (`fs_clean=0`, FS_NEEDSFSCK) lê e recusa escrever; SU+J limpo escreve sem registrar no journal (o `fsck_ffs` vê journal velho e faz a verificação completa) e sujfree ≠ 0 recusa; snapshots (`mksnap_ffs`) aparecem como arquivos `.snap/*` (leitura) e qualquer escrita é recusada (exigiria copy-on-write); 4.2BSD e pré-FreeBSD 5 só leitura; NetBSD WAPBL não distinguível de NFSv4 sem `FS_METACKHASH`: recusa (sem VM NetBSD).

## LUKS em btrfs de vários dispositivos (grupo 3)
- `tools/make_luks_btrfs_multi.sh` (host, root): mkfs.btrfs -M raid1 em dois loops de 100 MiB, grava arquivos, cada membro vira um LUKS2 (chave mestra própria, mesma senha `correct horse battery`); só os blocos de 1 MiB não nulos são cifrados (resto é buraco). Saída `fixtures/luks/luks-btrfs-{0,1}.img.gz` e `luks-btrfs.manifest`.
- Motor: `Header::read` + `master_key` + `open` por membro, depois `BtrfsFs::open_devices`. Juiz: python independente decifra e `btrfs check --readonly`. `cryptsetup open` não roda no host (sem dm_mod).

## Chaves apagadas ao fechar, XFS grupos realtime, LUKS em ZFS (zip bz)
- `App::forget_keys` (chamada por `close_target`), `Secret` para senha e keyfile, `wipe_string` para `KeyRing` e janela de chaves; `holds_keys()` para teste.
- xfsprogs 6.17 compilado em /home/claude/xfsb (git.kernel.org, não vai no zip): `mkfs.xfs -m metadir=1,reflink=1,rmapbt=1 -r rtdev=...,rgsize=48m`. `Sb::rt_group_address` mapeia `grupo << rgblklog | bloco` para o deslocamento no dispositivo.
- Espelho ZFS em LUKS: VM cria o pool em loops (começa no byte 0, sem partição); `tools/luks_wrap.sh` (host) envolve cada imagem em LUKS2. O kernel da VM (6.8) falha em `luksFormat` ("IO error while decrypting keyslot"; cripto de usuário), por isso o LUKS é feito no host.
- GUI multi-dispositivo em LUKS (zip ca): LuksKey guarda a senha e os contêineres irmãos; ver pendencias.

## cc: companheiros dentro de LUKS, qualquer extensão, P51
- `find_companions` usa `companion_candidates` (pasta inteira, qualquer extensão, até 512 arquivos) quando não há LUKS; com LUKS, os contêineres irmãos (achados pela mesma lista) e a mesma senha.
- `f2fs_members_in_luks`: nome do superbloco primeiro; senão tamanho único em [tamanho, tamanho+4 MiB).
- Armadilha dos testes: contêiner com buraco decifra para ruído; XFS (varredura do log) e F2FS (SIT/bitmaps) leem áreas zeradas. `LUKS_WRAP_FULL` cifra tudo numa chamada.
- P51: `status.no_linux_partition` quando `parts` não está vazio e nenhuma partição é Linux.


## ce
ZFS: clone com livelist é escrito (ALLOC/FREE na livelist, frees descontam used/comp/uncomp); clone com snapshots próprios segue recusado. Juiz: tools/livelist_check.py.


## cf
ZFS: escrita com um membro ausente (raidz/espelho); juiz tools/judge_zfs_degraded.sh e zdb.


## cg
LUKS: Argon2id 1 GiB cronometrado (3,4 s) e contêiner dentro de partição GPT aberto pela lista de volumes.


## ch
XFS: leitura e escrita em grupos realtime (variante sem rmap/refcount) com segunda VM de kernel 6.19; ver pendencias.md.

## ch (F2FS device_alias)
Ver `notes/pendencias.md` (seção ch, continuação) e `tools/f2fs-git/README.md`. Teste `f2fs_alias`, juiz `tools/judge_f2fs_alias.sh` (kernel 6.19 na VM2).

## ch (XFS rtg rmap/refcount, APFS Fusion)
Ver `notes/pendencias.md` (seção ch, continuação). Código: `fs_xfs_rt.rs` (`rt_map_add`, `rt_release`), `fs_apfs_container.rs` (`Tier2`, `locate`, `open_with`).
