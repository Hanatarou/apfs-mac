# Notas das revisões be, bf e bg

- ZFS: veredito do `zdb -bcc` entra no cache de veredito (chave = tamanho + nome do pool + hash do diretório da imagem). `RAWFS_FIXED_TIME` (segundos) fixa o relógio do escritor ZFS (hora do uberblock e sal) para que gravações iguais gerem bytes iguais; o harness define 1800000000.
- ZFS: `zfs_write_checksum_sha512` escreve num dataset `checksum=sha512` e o zdb confere.
- App: apagar e mover em lote seguem depois de erro de uma entrada; param só em erro do volume (Io, BadImage, Corrupt, Dirty). Mensagem final: `<texto> feitos/total: erro`.
- ext4: órfão com links>0 (truncate interrompido) é concluído no primeiro modo de escrita (arquivos com extents). Mapeado por blocos (sem extents) segue recusando.
- ext4 e F2FS: apagar entrada de pasta cifrada sem a chave pelo nome-substituto `<encrypted name ...>` (arquivo, pasta vazia; pasta não vazia recusa).
- ext4: `ea_inode` com quota (o dono do inode paga 1 inode por valor; blocos já entram em `i_blocks`; o inode do valor não conta); temporizadores de limite suave dos registros de quota (início ao passar do limite, fim ao voltar). Juiz: `e2fsck`.
- F2FS: `quota_ino` escrita (ver NOTES-f2fs.md). Juiz: `fsck.f2fs` (o juiz dos testes agora enxerga as mensagens de quota).
- XFS: bloco de diretório em mais de um extent, escrito (ver NOTES-xfs.md). Juiz: `xfs_repair -n`.
- Não feito: casefold + criptografia (ext4, F2FS), limites duros de quota, temporizadores no F2FS, truncate interrompido sem extents no ext4. Ver `RawFSManager-pendencias.md`.
- bg: F2FS com temporizadores de quota; ext4 com truncate interrompido também em arquivo mapeado por blocos (direto, indireto, duplo e triplo; testado até o duplo, com `e2fsck`).
- bg, reflink do XFS: nenhuma operação do motor chega a dividir extents compartilhados (só substituir/apagar arquivo inteiro, que já são testados com `xfs_repair`); criar reflink seria recurso novo.
