-- Pontos feitos depois da 1ª volta podem valer menos (ex.: 0.65 = 35% a menos).
-- null = sem desconto (comportamento antigo). Vale só para a corrida de pessoas (v_ranking_promotores).
alter table campanhas add column if not exists fator_voltas_extras numeric;

create or replace view v_ranking_promotores as
 WITH pts AS (
         SELECT cp.campanha_id,
            cp.usuario_id AS promotor_id,
            c.casas,
            c.voltas_max,
            c.fator_voltas_extras,
            (COALESCE(( SELECT sum(v.pontos) AS sum
                   FROM v_pontos_promotor v
                  WHERE ((v.campanha_id = cp.campanha_id) AND (v.promotor_id = cp.usuario_id))), (0)::bigint))::integer AS pontos_brutos,
            ( SELECT max(l.criado_em) AS max
                   FROM (lancamento_campanhas lc
                     JOIN lancamentos l ON ((l.id = lc.lancamento_id)))
                  WHERE ((lc.campanha_id = cp.campanha_id) AND (l.promotor_id = cp.usuario_id) AND (lc.status = 'valido'::text))) AS ultimo_lanc
           FROM (campanha_participantes cp
             JOIN campanhas c ON ((c.id = cp.campanha_id)))
        ), efe AS (
         SELECT pts.*,
                CASE
                    WHEN pts.fator_voltas_extras IS NOT NULL AND pts.pontos_brutos > pts.casas
                    THEN pts.casas + floor((pts.pontos_brutos - pts.casas) * pts.fator_voltas_extras)::integer
                    ELSE pts.pontos_brutos
                END AS pontos_efetivos
           FROM pts
        ), lim AS (
         SELECT efe.campanha_id,
            efe.promotor_id,
            efe.casas,
            efe.voltas_max,
            efe.pontos_brutos,
            efe.ultimo_lanc,
                CASE
                    WHEN (efe.voltas_max IS NULL) THEN efe.pontos_efetivos
                    ELSE LEAST(efe.pontos_efetivos, (efe.voltas_max * efe.casas))
                END AS pontos
           FROM efe
        )
 SELECT campanha_id,
    promotor_id,
    pontos,
        CASE
            WHEN ((voltas_max IS NOT NULL) AND (pontos >= (voltas_max * casas))) THEN voltas_max
            ELSE ((pontos / casas) + 1)
        END AS volta,
        CASE
            WHEN ((voltas_max IS NOT NULL) AND (pontos >= (voltas_max * casas))) THEN casas
            ELSE (pontos % casas)
        END AS casa_na_volta,
    rank() OVER (PARTITION BY campanha_id ORDER BY pontos DESC) AS posicao,
    row_number() OVER (PARTITION BY campanha_id ORDER BY pontos DESC, ultimo_lanc, promotor_id) AS ordem
   FROM lim;

-- Corrida das Gerentes (campanha 3): 2 voltas, 2ª volta com 35% a menos.
update campanhas set voltas_max = 2, fator_voltas_extras = 0.65 where id = 3;
